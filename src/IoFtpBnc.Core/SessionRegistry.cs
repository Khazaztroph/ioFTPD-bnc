using System.Collections.Concurrent;

namespace IoFtpBnc.Core;

public sealed record SessionSnapshot(Guid Id, string Client, DateTimeOffset ConnectedAt, string State, long BytesUp, long BytesDown);
public sealed record BouncerMetrics(DateTimeOffset StartedAt, int ActiveSessions, long TotalSessions, long BytesUp, long BytesDown);

public sealed class SessionRegistry
{
    private sealed class MutableSession(string client)
    {
        public string Client { get; } = client;
        public DateTimeOffset ConnectedAt { get; } = DateTimeOffset.UtcNow;
        public string State = "connecting";
        public long BytesUp;
        public long BytesDown;
    }

    private readonly ConcurrentDictionary<Guid, MutableSession> _sessions = new();
    private readonly DateTimeOffset _startedAt = DateTimeOffset.UtcNow;
    private long _totalSessions;
    private long _bytesUp;
    private long _bytesDown;

    public Guid Add(string client)
    {
        var id = Guid.NewGuid();
        _sessions[id] = new MutableSession(client);
        Interlocked.Increment(ref _totalSessions);
        return id;
    }

    public void SetState(Guid id, string state)
    {
        if (_sessions.TryGetValue(id, out var session)) session.State = state;
    }

    public void AddTraffic(Guid id, long up, long down)
    {
        if (!_sessions.TryGetValue(id, out var session)) return;
        Interlocked.Add(ref session.BytesUp, up);
        Interlocked.Add(ref session.BytesDown, down);
        Interlocked.Add(ref _bytesUp, up);
        Interlocked.Add(ref _bytesDown, down);
    }

    public void Remove(Guid id) => _sessions.TryRemove(id, out _);

    public IReadOnlyList<SessionSnapshot> Snapshot() => _sessions.Select(pair =>
        new SessionSnapshot(pair.Key, pair.Value.Client, pair.Value.ConnectedAt, pair.Value.State,
            Interlocked.Read(ref pair.Value.BytesUp), Interlocked.Read(ref pair.Value.BytesDown)))
        .OrderBy(x => x.ConnectedAt).ToArray();

    public BouncerMetrics Metrics() => new(
        _startedAt,
        _sessions.Count,
        Interlocked.Read(ref _totalSessions),
        Interlocked.Read(ref _bytesUp),
        Interlocked.Read(ref _bytesDown));
}
