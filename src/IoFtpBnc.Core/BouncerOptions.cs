using System.Net;

namespace IoFtpBnc.Core;

public sealed class BouncerOptions
{
    public const string SectionName = "Bouncer";

    public string ListenAddress { get; set; } = "0.0.0.0";
    public int ListenPort { get; set; } = 2121;
    public string AdvertisedAddress { get; set; } = "127.0.0.1";
    public string UpstreamHost { get; set; } = "127.0.0.1";
    public int UpstreamPort { get; set; } = 21;
    public int PassivePortStart { get; set; } = 50000;
    public int PassivePortEnd { get; set; } = 50100;
    public string CertificatePath { get; set; } = string.Empty;
    public string CertificateKeyPath { get; set; } = string.Empty;
    public string CertificatePassword { get; set; } = string.Empty;
    public bool ValidateUpstreamCertificate { get; set; } = true;
    public int ConnectTimeoutSeconds { get; set; } = 10;

    public IPAddress GetListenAddress() =>
        IPAddress.TryParse(ListenAddress, out var address)
            ? address
            : throw new InvalidOperationException($"Bouncer:ListenAddress '{ListenAddress}' is not an IP address.");

    public void Validate()
    {
        _ = GetListenAddress();
        if (ListenPort is < 1 or > 65535) throw new InvalidOperationException("Bouncer:ListenPort must be between 1 and 65535.");
        if (UpstreamPort is < 1 or > 65535) throw new InvalidOperationException("Bouncer:UpstreamPort must be between 1 and 65535.");
        if (PassivePortStart is < 1024 or > 65535 || PassivePortEnd < PassivePortStart || PassivePortEnd > 65535)
            throw new InvalidOperationException("Bouncer passive port range must be between 1024 and 65535, with start <= end.");
        if (string.IsNullOrWhiteSpace(UpstreamHost)) throw new InvalidOperationException("Bouncer:UpstreamHost is required.");
        if (!IPAddress.TryParse(AdvertisedAddress, out var advertised) || advertised.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            throw new InvalidOperationException("Bouncer:AdvertisedAddress must currently be an IPv4 address.");
    }
}
