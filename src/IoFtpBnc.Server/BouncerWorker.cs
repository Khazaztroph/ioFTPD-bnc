using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using IoFtpBnc.Core;
using Microsoft.Extensions.Options;

namespace IoFtpBnc.Server;

public sealed class BouncerWorker(
    IOptions<BouncerOptions> options,
    SessionRegistry sessions,
    ILogger<BouncerWorker> logger) : BackgroundService
{
    private static readonly HashSet<string> DataCommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "LIST", "MLSD", "NLST", "RETR", "STOR", "APPE", "STOU"
    };

    private readonly BouncerOptions _options = options.Value;
    private TcpListener? _listener;
    private X509Certificate2? _certificate;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _options.Validate();
        _certificate = LoadCertificate();
        _listener = new TcpListener(_options.GetListenAddress(), _options.ListenPort);
        _listener.Start();
        logger.LogInformation("FTP bouncer listening on {Address}:{Port}; upstream {Host}:{UpstreamPort}",
            _options.ListenAddress, _options.ListenPort, _options.UpstreamHost, _options.UpstreamPort);
        if (_certificate is null)
            logger.LogWarning("Explicit FTPS is disabled because no server certificate could be loaded");
        else
            logger.LogInformation("Explicit FTPS ready with certificate {Subject}", _certificate.Subject);

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                var client = await _listener.AcceptTcpClientAsync(stoppingToken);
                _ = HandleClientSafelyAsync(client, stoppingToken);
            }
        }
        finally
        {
            _listener.Stop();
        }
    }

    private async Task HandleClientSafelyAsync(TcpClient client, CancellationToken stoppingToken)
    {
        var remote = client.Client.RemoteEndPoint?.ToString() ?? "unknown";
        var id = sessions.Add(remote);
        try
        {
            await HandleClientAsync(id, client, stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Session {SessionId} from {Remote} ended with an error", id, remote);
        }
        finally
        {
            client.Dispose();
            sessions.Remove(id);
            logger.LogInformation("Session {SessionId} closed", id);
        }
    }

    private async Task HandleClientAsync(Guid id, TcpClient client, CancellationToken cancellationToken)
    {
        var upstreamClient = new TcpClient();
        using var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        connectTimeout.CancelAfter(TimeSpan.FromSeconds(_options.ConnectTimeoutSeconds));
        await upstreamClient.ConnectAsync(_options.UpstreamHost, _options.UpstreamPort, connectTimeout.Token);

        await using var clientControl = new FtpControlConnection(client);
        await using var upstreamControl = new FtpControlConnection(upstreamClient);

        var greeting = await ReadReplyAsync(upstreamControl.Reader, cancellationToken);
        await ForwardReplyAsync(greeting, clientControl.Writer, cancellationToken);
        sessions.AddTraffic(id, 0, WireLength(greeting.Lines));
        sessions.SetState(id, "connected");
        logger.LogInformation("Session {SessionId} connected to upstream", id);
        var dataProtected = false;

        while (!cancellationToken.IsCancellationRequested)
        {
            var command = await clientControl.Reader.ReadLineAsync(cancellationToken);
            if (command is null) break;
            sessions.AddTraffic(id, Encoding.ASCII.GetByteCount(command) + 2, 0);
            var verb = CommandPolicy.Verb(command);
            logger.LogDebug("Session {SessionId} C> {Command}", id, CommandPolicy.ForLog(command));

            if (verb == "AUTH")
            {
                if (_certificate is null)
                {
                    const string unavailable = "534 FTPS unavailable: configure a server certificate";
                    await clientControl.Writer.WriteLineAsync(unavailable.AsMemory(), cancellationToken);
                    sessions.AddTraffic(id, 0, Encoding.ASCII.GetByteCount(unavailable) + 2);
                    continue;
                }
                if (clientControl.IsSecure)
                {
                    const string alreadySecure = "503 Control channel is already protected";
                    await clientControl.Writer.WriteLineAsync(alreadySecure.AsMemory(), cancellationToken);
                    sessions.AddTraffic(id, 0, Encoding.ASCII.GetByteCount(alreadySecure) + 2);
                    continue;
                }

                var mechanism = command.Length > 4 ? command[4..].Trim() : string.Empty;
                if (!mechanism.Equals("TLS", StringComparison.OrdinalIgnoreCase) &&
                    !mechanism.Equals("SSL", StringComparison.OrdinalIgnoreCase))
                {
                    const string unsupportedAuth = "504 Supported AUTH mechanism is TLS";
                    await clientControl.Writer.WriteLineAsync(unsupportedAuth.AsMemory(), cancellationToken);
                    sessions.AddTraffic(id, 0, Encoding.ASCII.GetByteCount(unsupportedAuth) + 2);
                    continue;
                }

                await upstreamControl.Writer.WriteLineAsync("AUTH TLS".AsMemory(), cancellationToken);
                var authReply = await ReadReplyAsync(upstreamControl.Reader, cancellationToken);
                if (authReply.Code is not (234 or 334))
                {
                    await ForwardReplyAsync(authReply, clientControl.Writer, cancellationToken);
                    sessions.AddTraffic(id, 0, WireLength(authReply.Lines));
                    continue;
                }

                await upstreamControl.UpgradeAsClientAsync(_options.UpstreamHost, _options.ValidateUpstreamCertificate, cancellationToken);
                await ForwardReplyAsync(authReply, clientControl.Writer, cancellationToken);
                sessions.AddTraffic(id, 0, WireLength(authReply.Lines));
                await clientControl.UpgradeAsServerAsync(_certificate, cancellationToken);
                sessions.SetState(id, "secure");
                logger.LogInformation("Session {SessionId} upgraded to explicit FTPS", id);
                continue;
            }

            if (!CommandPolicy.IsSupported(command))
            {
                const string unsupportedReply = "502 Active mode is not supported yet";
                await clientControl.Writer.WriteLineAsync(unsupportedReply.AsMemory(), cancellationToken);
                sessions.AddTraffic(id, 0, Encoding.ASCII.GetByteCount(unsupportedReply) + 2);
                continue;
            }

            await upstreamControl.Writer.WriteLineAsync(command.AsMemory(), cancellationToken);
            var reply = await ReadReplyAsync(upstreamControl.Reader, cancellationToken);

            if (verb == "PROT" && reply.Code is >= 200 and < 300)
            {
                var level = command.Length > 4 ? command[4..].Trim() : string.Empty;
                dataProtected = level.Equals("P", StringComparison.OrdinalIgnoreCase);
            }

            if (verb is "PASV" or "EPSV" && FtpProtocol.TryParsePassiveEndpoint(reply, _options.UpstreamHost, out var dataHost, out var dataPort))
            {
                var dataListener = CreatePassiveListener();
                var localPort = ((IPEndPoint)dataListener.LocalEndpoint).Port;
                var passiveReply = FtpProtocol.PassiveReply(reply.Code, _options.AdvertisedAddress, localPort);
                await clientControl.Writer.WriteLineAsync(passiveReply.AsMemory(), cancellationToken);
                sessions.AddTraffic(id, 0, Encoding.ASCII.GetByteCount(passiveReply) + 2);
                logger.LogInformation("Session {SessionId} passive relay {LocalPort} -> {UpstreamHost}:{UpstreamPort}, protected={Protected}",
                    id, localPort, dataHost, dataPort, dataProtected);
                _ = RelayDataSafelyAsync(id, dataListener, dataHost, dataPort, dataProtected, cancellationToken);
            }
            else
            {
                await ForwardReplyAsync(reply, clientControl.Writer, cancellationToken);
                sessions.AddTraffic(id, 0, WireLength(reply.Lines));
            }

            // FTP data commands have a preliminary 125/150 reply followed by
            // a final 226/250 reply after the data socket closes. Keep the
            // control channel synchronized and forward both replies before
            // accepting the next client command.
            if (DataCommands.Contains(verb) && reply.Code is 125 or 150)
            {
                var completion = await ReadReplyAsync(upstreamControl.Reader, cancellationToken);
                await ForwardReplyAsync(completion, clientControl.Writer, cancellationToken);
                sessions.AddTraffic(id, 0, WireLength(completion.Lines));
                logger.LogInformation("Session {SessionId} {Command} completed with {StatusCode}", id, verb, completion.Code);
            }

            if (verb == "QUIT") break;
        }
    }

    private TcpListener CreatePassiveListener()
    {
        var size = _options.PassivePortEnd - _options.PassivePortStart + 1;
        var first = Random.Shared.Next(size);
        for (var offset = 0; offset < size; offset++)
        {
            var port = _options.PassivePortStart + ((first + offset) % size);
            var listener = new TcpListener(_options.GetListenAddress(), port);
            try
            {
                listener.Start(1);
                return listener;
            }
            catch (SocketException)
            {
                listener.Stop();
            }
        }

        throw new IOException($"No free passive port in {_options.PassivePortStart}-{_options.PassivePortEnd}.");
    }

    private async Task RelayDataSafelyAsync(Guid id, TcpListener listener, string upstreamHost, int upstreamPort, bool protectedData, CancellationToken cancellationToken)
    {
        try
        {
            using (listener)
            using (var clientData = await listener.AcceptTcpClientAsync(cancellationToken))
            using (var upstreamData = new TcpClient())
            {
                logger.LogInformation("Session {SessionId} data client connected from {Remote}", id, clientData.Client.RemoteEndPoint);
                await upstreamData.ConnectAsync(upstreamHost, upstreamPort, cancellationToken);
                logger.LogInformation("Session {SessionId} upstream data socket connected to {Host}:{Port}", id, upstreamHost, upstreamPort);
                Stream clientStream = clientData.GetStream();
                Stream upstreamStream = upstreamData.GetStream();
                SslStream? clientTls = null;
                SslStream? upstreamTls = null;
                if (protectedData)
                {
                    if (_certificate is null) throw new InvalidOperationException("A protected data channel was requested without a server certificate.");
                    upstreamTls = new SslStream(upstreamStream, false,
                        _options.ValidateUpstreamCertificate ? null : static (_, _, _, _) => true);
                    var upstreamAuthentication = upstreamTls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                    {
                        TargetHost = _options.UpstreamHost,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        CertificateRevocationCheckMode = _options.ValidateUpstreamCertificate ? X509RevocationMode.Online : X509RevocationMode.NoCheck
                    }, cancellationToken);

                    clientTls = new SslStream(clientStream, false);
                    var clientAuthentication = clientTls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = _certificate,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                    }, cancellationToken);

                    logger.LogInformation("Session {SessionId} starting protected data TLS on both relay legs", id);
                    await Task.WhenAll(upstreamAuthentication, clientAuthentication);
                    logger.LogInformation("Session {SessionId} protected data TLS established: client={ClientProtocol}, upstream={UpstreamProtocol}",
                        id, clientTls.SslProtocol, upstreamTls.SslProtocol);
                    upstreamStream = upstreamTls;
                    clientStream = clientTls;
                }

                var traffic = await StreamRelay.CopyDuplexAsync(clientStream, upstreamStream, cancellationToken);
                sessions.AddTraffic(id, traffic.ClientToServer, traffic.ServerToClient);
                logger.LogInformation("Session {SessionId} data relay completed: up={BytesUp}, down={BytesDown}",
                    id, traffic.ClientToServer, traffic.ServerToClient);
                if (clientTls is not null) await clientTls.DisposeAsync();
                if (upstreamTls is not null) await upstreamTls.DisposeAsync();
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Passive data relay failed for session {SessionId}", id);
        }
        finally
        {
            listener.Stop();
        }
    }

    private static async Task<FtpReply> ReadReplyAsync(StreamReader reader, CancellationToken cancellationToken)
    {
        var first = await reader.ReadLineAsync(cancellationToken) ?? throw new IOException("Upstream closed the control connection.");
        if (first.Length < 3 || !int.TryParse(first[..3], out var code)) throw new IOException($"Invalid FTP reply: {first}");
        var lines = new List<string> { first };
        if (first.Length > 3 && first[3] == '-')
        {
            var terminator = $"{code} ";
            while (true)
            {
                var line = await reader.ReadLineAsync(cancellationToken) ?? throw new IOException("Upstream closed a multiline reply.");
                lines.Add(line);
                if (line.StartsWith(terminator, StringComparison.Ordinal)) break;
            }
        }
        return new FtpReply(code, lines);
    }

    private static async Task ForwardReplyAsync(FtpReply reply, StreamWriter writer, CancellationToken cancellationToken)
    {
        foreach (var line in reply.Lines) await writer.WriteLineAsync(line.AsMemory(), cancellationToken);
    }

    private static long WireLength(IEnumerable<string> lines) =>
        lines.Sum(line => (long)Encoding.ASCII.GetByteCount(line) + 2);

    private X509Certificate2? LoadCertificate()
    {
        if (string.IsNullOrWhiteSpace(_options.CertificatePath)) return null;
        try
        {
            if (!string.IsNullOrWhiteSpace(_options.CertificateKeyPath))
            {
                using var pem = X509Certificate2.CreateFromPemFile(_options.CertificatePath, _options.CertificateKeyPath);
                return new X509Certificate2(pem.Export(X509ContentType.Pkcs12), (string?)null,
                    X509KeyStorageFlags.Exportable);
            }

            return new X509Certificate2(_options.CertificatePath, _options.CertificatePassword,
                X509KeyStorageFlags.Exportable);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Could not load FTPS certificate from {CertificatePath}", _options.CertificatePath);
            return null;
        }
    }
}
