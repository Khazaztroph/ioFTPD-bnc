# Architecture

ioFTPD-bnc keeps the data plane independent from its administration UI.

```text
FTP client -> IoFtpBnc.Server -> ioFTPD
                    |
                    +-> loopback admin API -> future Avalonia GUI
```

`IoFtpBnc.Core` contains dependency-free protocol and relay primitives. The server
owns sockets and process lifetime. A GUI must use the admin API rather than loading
the listener in-process, allowing the daemon to run as a Windows Service or systemd
unit with no desktop session.

## Passive transfers

For PASV/EPSV, the bouncer parses ioFTPD's endpoint, opens a temporary local data
listener, rewrites the reply sent to the client, then copies both directions with
64 KiB buffers. Listeners are allocated from the configured fixed passive range,
making firewall and NAT configuration predictable. The control channel stays
responsive while data is transferred.

The IP address advertised by the upstream PASV reply is intentionally ignored;
the data connection uses `UpstreamHost`, just like the control connection. This
supports ioFTPD behind NAT and prevents an upstream reply from turning the relay
into an FTP bounce toward an unrelated host.

## Security boundary

The admin API is loopback-only by default. Password commands are masked in logs.
Explicit FTPS terminates at the bouncer and starts an independent TLS connection
to ioFTPD. `PROT P` applies the same two-sided TLS model to every passive data
connection. Upstream certificate validation is configurable for local self-signed
ioFTPD installations. Remote administration must not be exposed without explicit
authentication.
