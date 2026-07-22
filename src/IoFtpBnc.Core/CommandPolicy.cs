namespace IoFtpBnc.Core;

public static class CommandPolicy
{
    private static readonly HashSet<string> Unsupported = new(StringComparer.OrdinalIgnoreCase)
    {
        "PORT", "EPRT"
    };

    public static string Verb(string line)
    {
        var separator = line.IndexOf(' ');
        return (separator < 0 ? line : line[..separator]).Trim().ToUpperInvariant();
    }

    public static bool IsSupported(string line) => !Unsupported.Contains(Verb(line));

    public static string ForLog(string line) =>
        Verb(line) is "PASS" or "ACCT" ? $"{Verb(line)} ********" : line;
}
