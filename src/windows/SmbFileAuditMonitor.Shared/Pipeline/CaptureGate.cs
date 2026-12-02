namespace SmbFileAuditMonitor.Shared.Pipeline;

/// <summary>Asynchrone Schranke, mit der die Erfassung pausiert und fortgesetzt wird.</summary>
internal sealed class CaptureGate
{
    private readonly Lock _lock = new();
    private TaskCompletionSource _open = CreateOpen();

    /// <summary>Ob die Erfassung gerade pausiert.</summary>
    public bool IsPaused
    {
        get
        {
            lock (_lock)
                return !_open.Task.IsCompleted;
        }
    }

    /// <summary>Schließt die Schranke; wiederholte Aufrufe sind wirkungslos.</summary>
    public void Pause()
    {
        lock (_lock)
        {
            if (_open.Task.IsCompleted)
                _open = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }
    }

    /// <summary>Öffnet die Schranke.</summary>
    public void Resume()
    {
        lock (_lock)
            _open.TrySetResult();
    }

    /// <summary>Wartet, bis die Schranke offen ist.</summary>
    public Task WaitAsync(CancellationToken ct)
    {
        lock (_lock)
            return _open.Task.WaitAsync(ct);
    }

    private static TaskCompletionSource CreateOpen()
    {
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        tcs.SetResult();
        return tcs;
    }
}
