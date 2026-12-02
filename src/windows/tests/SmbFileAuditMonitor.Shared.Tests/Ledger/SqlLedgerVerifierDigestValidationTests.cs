using SmbFileAuditMonitor.Shared.Ledger;

namespace SmbFileAuditMonitor.Shared.Tests.Ledger;

/// <summary>Digest-Eingabe wird vor jedem SQL-Aufruf geprüft: leer oder ungültig darf nie als „verifiziert“ gelten.</summary>
public sealed class SqlLedgerVerifierDigestValidationTests
{
    // Ungültiger Server: wird die Prüfung nicht vorher abgebrochen, wirft der Test eine Verbindungsausnahme.
    private static SqlLedgerVerifier Sut() => new("Server=127.0.0.1,1;Connect Timeout=1;Encrypt=false");

    [Theory]
    [InlineData(null)] // leere Liste
    [InlineData("kein json")]
    [InlineData("""{"database_name":"d","block_id":1}""")]
    [InlineData("""{"database_name":"d","block_id":1,"hash":"0x01","path":"\\\\evil\\share"}""")]
    [InlineData("""{"database_name":"d","block_id":1,"hash":"0x01","hash":"0x02"}""")]
    [InlineData("""[{"database_name":"d","block_id":1,"hash":"0x01"}]""")]
    public async Task Verifizieren_ungueltigeOderLeereDigests_istFehlgeschlagenOhneSqlAufruf(string? digest)
    {
        IReadOnlyList<string> digests = digest is null ? [] : [digest];

        var outcome = await Sut().VerifyAsync(digests, CancellationToken.None);

        Assert.False(outcome.Succeeded);
        Assert.False(string.IsNullOrWhiteSpace(outcome.FailureDetail));
    }
}
