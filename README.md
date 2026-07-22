# ioFTPD-bnc

A fast, modern, cross-platform FTP/FTPS bouncer built for ioFTPD. The daemon runs on
Windows and Linux and exposes a small local admin API intended for the upcoming
Avalonia desktop GUI.

> Project status: early MVP. Use it in a test environment before exposing it to
> the internet.

## What works today

- Asynchronous multi-client FTP control-channel proxy
- Explicit FTPS termination (`AUTH TLS`) on control and protected data channels
- Passive `PASV` and `EPSV` data relaying (LIST, RETR, STOR and FXP-safe commands)
- Configurable fixed passive port range for firewall and NAT rules
- ioFTPD and custom `SITE` commands pass through unchanged
- Multiline FTP replies
- Credential masking in logs
- Live health and session/traffic API
- Responsive built-in administration dashboard
- IPv4 listener on Windows and Linux

Active mode (`PORT`/`EPRT`) is deliberately rejected until its relay implementation
is complete. Plain FTP remains available for legacy accounts but sends credentials
unencrypted.

## Run

Install the .NET 8 SDK, edit
`src/IoFtpBnc.Server/appsettings.json`, or create an ignored
`src/IoFtpBnc.Server/appsettings.Local.json` for machine-specific overrides,
then run:

```powershell
dotnet run --project src/IoFtpBnc.Server
```

Build and run the dependency-free regression suite:

```powershell
dotnet build IoFtpBnc.sln --configuration Release
dotnet run --project tests/IoFtpBnc.Tests --configuration Release
```

The defaults are:

- FTP bouncer: `0.0.0.0:2121`
- Upstream ioFTPD: `127.0.0.1:21`
- Local admin API: `http://127.0.0.1:8080`

Open `http://127.0.0.1:8080` for the live dashboard.

Set `Bouncer:AdvertisedAddress` to the IPv4 address FTP clients can use to reach
the bouncer. This is required for passive transfers. Allow TCP ports
`Bouncer:PassivePortStart` through `Bouncer:PassivePortEnd` (default
`50000-50100`) in the host firewall and forward that range when clients connect
through a NAT router.

For explicit FTPS, configure either a PEM certificate plus key:

```json
"CertificatePath": "/etc/ioftpd-bnc/server.pem",
"CertificateKeyPath": "/etc/ioftpd-bnc/server.key"
```

or a PFX file by leaving `CertificateKeyPath` empty and setting
`CertificatePassword`. The included Windows example points to ioFTPD's existing
certificate. `ValidateUpstreamCertificate` is disabled in that local-loopback
example because ioFTPD commonly uses a self-signed certificate; enable validation
when the upstream certificate chains correctly and matches `UpstreamHost`.

## Admin API

- `GET /health` — readiness and current UTC time
- `GET /api/sessions` — connected clients, state and relayed byte counts
- `GET /api/metrics` — process lifetime totals and current session count
- `GET /api/config` — non-secret listener and route summary

The API binds to loopback by default and has no remote authentication yet.

## Repository layout

```text
src/IoFtpBnc.Core    protocol, policy, state and stream relay primitives
src/IoFtpBnc.Server  FTP listener and local admin API
tests/IoFtpBnc.Tests protocol and security regression tests
docs                 architecture and roadmap
```

## Roadmap

1. Implicit FTPS and certificate lifecycle management
2. IPv6 and active-mode relay
3. Optional native Avalonia GUI using the admin API
4. Multiple upstreams, health checks and failover
5. Windows Service/systemd packages, Docker image and GitHub releases

## License

No license has been selected yet. Add one before accepting external contributions.
