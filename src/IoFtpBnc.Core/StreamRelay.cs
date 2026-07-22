namespace IoFtpBnc.Core;

public static class StreamRelay
{
    public static async Task<(long ClientToServer, long ServerToClient)> CopyDuplexAsync(
        Stream client, Stream server, CancellationToken cancellationToken)
    {
        long up = 0;
        long down = 0;
        using var relayCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

        async Task CopyAsync(Stream source, Stream destination, Action<int> count)
        {
            var buffer = new byte[64 * 1024];
            while (true)
            {
                var read = await source.ReadAsync(buffer, relayCancellation.Token);
                if (read == 0) break;
                await destination.WriteAsync(buffer.AsMemory(0, read), relayCancellation.Token);
                count(read);
            }
            await destination.FlushAsync(relayCancellation.Token);
        }

        var upload = CopyAsync(client, server, n => Interlocked.Add(ref up, n));
        var download = CopyAsync(server, client, n => Interlocked.Add(ref down, n));
        // FTP data sockets are effectively one-way for LIST/MLSD/RETR/STOR.
        // Waiting for EOF in both directions creates a deadlock: the receiver
        // waits for us to close while we wait for the receiver to close. Once
        // either direction reaches a clean EOF all payload bytes are flushed;
        // cancel the idle mirror direction so the caller can close both legs.
        var completed = await Task.WhenAny(upload, download);
        await completed;
        relayCancellation.Cancel();
        try { await Task.WhenAll(upload, download); }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }
        catch (IOException) when (!cancellationToken.IsCancellationRequested) { }
        return (up, down);
    }
}
