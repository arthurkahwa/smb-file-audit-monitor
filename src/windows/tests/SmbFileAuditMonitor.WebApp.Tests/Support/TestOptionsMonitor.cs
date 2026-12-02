using Microsoft.Extensions.Options;

namespace SmbFileAuditMonitor.WebApp.Tests.Support;

/// <summary>Veränderlicher <see cref="IOptionsMonitor{TOptions}"/> für Tests: <see cref="Set"/> meldet die Änderung.</summary>
internal sealed class TestOptionsMonitor<T>(T initial) : IOptionsMonitor<T>
{
    private readonly List<Action<T, string?>> _listeners = [];
    private readonly object _lock = new();

    public T CurrentValue { get; private set; } = initial;

    public T Get(string? name) => CurrentValue;

    public void Set(T value)
    {
        Action<T, string?>[] listeners;
        lock (_lock)
        {
            CurrentValue = value;
            listeners = [.. _listeners];
        }

        foreach (var listener in listeners)
            listener(value, Options.DefaultName);
    }

    public IDisposable OnChange(Action<T, string?> listener)
    {
        lock (_lock)
            _listeners.Add(listener);
        return new Registration(() =>
        {
            lock (_lock)
                _listeners.Remove(listener);
        });
    }

    private sealed class Registration(Action dispose) : IDisposable
    {
        public void Dispose() => dispose();
    }
}
