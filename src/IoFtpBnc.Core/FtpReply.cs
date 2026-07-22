namespace IoFtpBnc.Core;

public sealed record FtpReply(int Code, IReadOnlyList<string> Lines)
{
    public string LastLine => Lines[^1];
}
