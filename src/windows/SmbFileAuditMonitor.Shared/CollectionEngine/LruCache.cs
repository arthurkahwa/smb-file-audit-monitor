namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>
/// LRU-Cache fester Kapazität (Dictionary + verkettete Liste). Nicht threadsicher;
/// Aufrufer synchronisieren selbst.
/// </summary>
public sealed class LruCache<TKey, TValue> where TKey : notnull
{
    private readonly int _capacity;
    private readonly Dictionary<TKey, LinkedListNode<(TKey Key, TValue Value)>> _map;
    private readonly LinkedList<(TKey Key, TValue Value)> _order = new();

    /// <summary>Erzeugt einen Cache mit der angegebenen Kapazität.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Kapazität ≤ 0.</exception>
    public LruCache(int capacity, IEqualityComparer<TKey>? comparer = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(capacity);
        _capacity = capacity;
        _map = new Dictionary<TKey, LinkedListNode<(TKey Key, TValue Value)>>(comparer);
    }

    /// <summary>Anzahl der Einträge.</summary>
    public int Count => _map.Count;

    /// <summary>Liest einen Eintrag und markiert ihn als zuletzt verwendet.</summary>
    public bool TryGet(TKey key, out TValue value)
    {
        if (_map.TryGetValue(key, out var node))
        {
            Touch(node);
            value = node.Value.Value;
            return true;
        }
        value = default!;
        return false;
    }

    /// <summary>Fügt ein oder aktualisiert; verdrängt bei Überlauf den ältesten Eintrag.</summary>
    public void Set(TKey key, TValue value)
    {
        if (_map.TryGetValue(key, out var node))
        {
            node.Value = (node.Value.Key, value);
            Touch(node);
            return;
        }

        if (_map.Count >= _capacity && _order.Last is { } oldest)
        {
            _map.Remove(oldest.Value.Key);
            _order.RemoveLast();
        }
        _map.Add(key, _order.AddFirst((key, value)));
    }

    private void Touch(LinkedListNode<(TKey Key, TValue Value)> node)
    {
        _order.Remove(node);
        _order.AddFirst(node);
    }
}
