using IoFtpBnc.Core;

var tests = new (string Name, Action Run)[]
{
    ("PASV parsing", () =>
    {
        var reply = new FtpReply(227, ["227 Entering Passive Mode (203,0,113,44,8,1)"]);
        Check(FtpProtocol.TryParsePassiveEndpoint(reply, "127.0.0.1", out var host, out var port), "PASV was not parsed");
        Equal("127.0.0.1", host);
        Equal(2049, port);
    }),
    ("EPSV parsing", () =>
    {
        var reply = new FtpReply(229, ["229 Entering Extended Passive Mode (|||4242|)"]);
        Check(FtpProtocol.TryParsePassiveEndpoint(reply, "ftp.example", out var host, out var port), "EPSV was not parsed");
        Equal("ftp.example", host);
        Equal(4242, port);
    }),
    ("credential masking", () =>
    {
        Equal("PASS ********", CommandPolicy.ForLog("PASS secret"));
        Equal("ACCT ********", CommandPolicy.ForLog("ACCT secret"));
        Equal("SITE WHO", CommandPolicy.ForLog("SITE WHO"));
    }),
    ("unsafe command rejection", () =>
    {
        Check(CommandPolicy.IsSupported("AUTH TLS"), "AUTH TLS was rejected");
        Check(!CommandPolicy.IsSupported("PORT 127,0,0,1,1,1"), "PORT was accepted");
        Check(!CommandPolicy.IsSupported("EPRT |1|127.0.0.1|1234|"), "EPRT was accepted");
    })
};

foreach (var test in tests)
{
    test.Run();
    Console.WriteLine($"PASS {test.Name}");
}

Console.WriteLine($"{tests.Length} protocol tests passed.");

static void Check(bool value, string message)
{
    if (!value) throw new InvalidOperationException(message);
}

static void Equal<T>(T expected, T actual)
{
    if (!EqualityComparer<T>.Default.Equals(expected, actual))
        throw new InvalidOperationException($"Expected '{expected}', got '{actual}'.");
}
