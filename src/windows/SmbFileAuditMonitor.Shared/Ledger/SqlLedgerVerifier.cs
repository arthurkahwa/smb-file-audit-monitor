using System.Data;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.Data;

namespace SmbFileAuditMonitor.Shared.Ledger;

/// <summary>
/// Verifikation über <c>sys.sp_verify_database_ledger</c> (Spec 0.6.3). Die Prozedur wirft bei Abweichung einen SQL-Fehler;
/// dieser wird zum Ergebnis „Manipulation erkannt“. Verbindungs- und Berechtigungsfehler (Fehlerklasse unter 16
/// bzw. keine Prozedurmeldung) bleiben Ausnahmen, damit sie nicht als Manipulation gedeutet werden.
/// </summary>
public sealed class SqlLedgerVerifier(string connectionString) : ILedgerVerifier
{
    private const int MaxDetail = 2000;

    /// <inheritdoc />
    public async Task<LedgerVerifyOutcome> VerifyAsync(IReadOnlyList<string> digestJsonObjects, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(digestJsonObjects);
        var digests = BuildDigestArray(digestJsonObjects, out var invalid);
        if (digests is null)
            return new LedgerVerifyOutcome(false, invalid);
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand("sys.sp_verify_database_ledger", connection)
        {
            CommandType = CommandType.StoredProcedure,
            CommandTimeout = 0,
        };
        cmd.Parameters.Add("@digest_locations", SqlDbType.NVarChar, -1).Value = digests;
        try
        {
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            return new LedgerVerifyOutcome(true, null);
        }
        catch (SqlException ex) when (ex.Class >= 10 && IsVerificationFailure(ex))
        {
            // Nur Typ und SQL-Fehlerangaben, nie der Meldungstext (#53): das Detail wird protokolliert, gespeichert und
            // über die API ausgeliefert
            var detail = SqlErrorDescription.Describe(ex);
            return new LedgerVerifyOutcome(false, detail.Length > MaxDetail ? detail[..MaxDetail] : detail);
        }
    }

    private static readonly string[] RequiredKeys = ["database_name", "block_id", "hash"];

    // Ohne gültigen Digest gibt es keinen Vertrauensanker: leer oder fremde Felder (z. B. Pfade) gelten als Fehlschlag.
    private static string? BuildDigestArray(IReadOnlyList<string> digestJsonObjects, out string? invalid)
    {
        invalid = null;
        if (digestJsonObjects.Count == 0)
        {
            invalid = "Kein Digest vorhanden – Verifikation ohne Vertrauensanker nicht möglich";
            return null;
        }

        var array = new JsonArray();
        foreach (var json in digestJsonObjects)
        {
            JsonObject? obj;
            bool valid;
            try
            {
                // Doppelte Schlüssel lösen erst beim Zugriff eine ArgumentException aus – daher alles im try.
                obj = JsonNode.Parse(json) as JsonObject;
                valid = obj is not null
                    && RequiredKeys.All(obj.ContainsKey)
                    && !obj.Any(p => p.Key is "path" or "location" or "digest_locations");
            }
            catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException)
            {
                obj = null;
                valid = false;
            }

            if (!valid || obj is null)
            {
                invalid = "Ungültiger Digest: JSON-Objekt mit database_name, block_id und hash erwartet";
                return null;
            }

            array.Add(obj);
        }

        return array.ToJsonString();
    }

    // 229/262 (Berechtigung) und Verbindungsfehler sind Betriebsprobleme, keine Manipulation
    private static bool IsVerificationFailure(SqlException ex) => ex.Number is not (229 or 262 or 297 or 300 or 2812);
}
