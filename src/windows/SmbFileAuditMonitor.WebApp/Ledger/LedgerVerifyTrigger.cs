using System.Threading.Channels;

namespace SmbFileAuditMonitor.WebApp.Ledger;

/// <summary>Anforderung einer sofortigen Verifikation (<c>POST /api/ledger/verify</c>) an den Hintergrunddienst.</summary>
public interface ILedgerVerifyTrigger
{
    /// <summary>Merkt eine Anforderung vor; mehrere offene Anforderungen werden zu einer zusammengefasst.</summary>
    bool TryTrigger();

    /// <summary>Wartet auf die nächste Anforderung.</summary>
    Task WaitAsync(CancellationToken ct);
}

/// <inheritdoc />
public sealed class LedgerVerifyTrigger : ILedgerVerifyTrigger
{
    private readonly Channel<bool> _channel = Channel.CreateBounded<bool>(new BoundedChannelOptions(1)
    {
        FullMode = BoundedChannelFullMode.DropWrite,
        SingleReader = true,
    });

    /// <inheritdoc />
    public bool TryTrigger() => _channel.Writer.TryWrite(true) || _channel.Reader.Count > 0;

    /// <inheritdoc />
    public async Task WaitAsync(CancellationToken ct) => await _channel.Reader.ReadAsync(ct).ConfigureAwait(false);
}
