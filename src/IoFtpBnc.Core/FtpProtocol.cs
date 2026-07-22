using System.Text.RegularExpressions;

namespace IoFtpBnc.Core;

public static partial class FtpProtocol
{
    [GeneratedRegex(@"^227.*\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)", RegexOptions.IgnoreCase)]
    private static partial Regex PasvRegex();

    [GeneratedRegex(@"^229.*\(\|\|\|(\d+)\|\)", RegexOptions.IgnoreCase)]
    private static partial Regex EpsvRegex();

    public static bool TryParsePassiveEndpoint(FtpReply reply, string upstreamHost, out string host, out int port)
    {
        host = upstreamHost;
        port = 0;

        if (reply.Code == 227)
        {
            var match = PasvRegex().Match(reply.LastLine);
            if (!match.Success) return false;
            port = int.Parse(match.Groups[5].Value) * 256 + int.Parse(match.Groups[6].Value);
            return true;
        }

        if (reply.Code == 229)
        {
            var match = EpsvRegex().Match(reply.LastLine);
            if (!match.Success) return false;
            port = int.Parse(match.Groups[1].Value);
            return true;
        }

        return false;
    }

    public static string PassiveReply(int originalCode, string advertisedAddress, int port) =>
        originalCode == 229
            ? $"229 Entering Extended Passive Mode (|||{port}|)"
            : $"227 Entering Passive Mode ({advertisedAddress.Replace('.', ',')},{port / 256},{port % 256})";
}
