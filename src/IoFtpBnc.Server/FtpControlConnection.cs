using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace IoFtpBnc.Server;

internal sealed class FtpControlConnection(TcpClient client) : IAsyncDisposable
{
    private Stream _stream = client.GetStream();

    public StreamReader Reader { get; private set; } = CreateReader(client.GetStream());
    public StreamWriter Writer { get; private set; } = CreateWriter(client.GetStream());
    public bool IsSecure { get; private set; }

    public async Task UpgradeAsServerAsync(X509Certificate2 certificate, CancellationToken cancellationToken)
    {
        PrepareForUpgrade();
        var ssl = new SslStream(_stream, leaveInnerStreamOpen: false);
        await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
        {
            ServerCertificate = certificate,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            ClientCertificateRequired = false,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck
        }, cancellationToken);
        ReplaceStream(ssl);
    }

    public async Task UpgradeAsClientAsync(string targetHost, bool validateCertificate, CancellationToken cancellationToken)
    {
        PrepareForUpgrade();
        RemoteCertificateValidationCallback? validation = validateCertificate
            ? null
            : static (_, _, _, _) => true;
        var ssl = new SslStream(_stream, leaveInnerStreamOpen: false, validation);
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = targetHost,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            CertificateRevocationCheckMode = validateCertificate ? X509RevocationMode.Online : X509RevocationMode.NoCheck
        }, cancellationToken);
        ReplaceStream(ssl);
    }

    private void PrepareForUpgrade()
    {
        Writer.Dispose();
        Reader.Dispose();
    }

    private void ReplaceStream(Stream stream)
    {
        _stream = stream;
        Reader = CreateReader(stream);
        Writer = CreateWriter(stream);
        IsSecure = true;
    }

    private static StreamReader CreateReader(Stream stream) => new(stream, Encoding.ASCII, false, 4096, true);
    private static StreamWriter CreateWriter(Stream stream) => new(stream, Encoding.ASCII, 4096, true) { NewLine = "\r\n", AutoFlush = true };

    public async ValueTask DisposeAsync()
    {
        await Writer.DisposeAsync();
        Reader.Dispose();
        await _stream.DisposeAsync();
        client.Dispose();
    }
}
