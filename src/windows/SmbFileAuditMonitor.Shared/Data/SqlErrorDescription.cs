using System.Globalization;
using Microsoft.Data.SqlClient;

namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Fehlerangaben eines SQL-Fehlers ohne Meldungstext. Wird von Ausnahmen implementiert, die SQL-Fehler tragen, sich aber
/// nicht als <see cref="SqlException"/> erzeugen lassen (Testdoppel).
/// </summary>
public interface ISqlErrorDetails
{
    /// <summary>Fehlernummer (<c>SqlException.Number</c>).</summary>
    int Number { get; }

    /// <summary>Fehlerstatus (<c>SqlException.State</c>).</summary>
    byte State { get; }

    /// <summary>Schweregrad (<c>SqlException.Class</c>).</summary>
    byte Class { get; }

    /// <summary>Name der auslösenden Prozedur, falls vorhanden.</summary>
    string? Procedure { get; }
}

/// <summary>Nummer, Status, Klasse und Prozedur eines SQL-Fehlers (ohne Meldungstext).</summary>
public sealed record SqlErrorDetails(int Number, byte State, byte Class, string? Procedure) : ISqlErrorDetails;

/// <summary>
/// Beschreibt Ausnahmen für Logs (Issue #48): Typname, bei SQL-Fehlern zusätzlich Nummer, Status, Klasse, Prozedur und für
/// bekannte Nummern ein Handlungshinweis. Meldungstexte werden nie übernommen, da sie Klaridentitäten (Login-Namen,
/// Werte aus Constraint-Verletzungen) oder Verbindungsdetails enthalten können.
/// </summary>
public static class SqlErrorDescription
{
    private static readonly Dictionary<int, string> Hints = new()
    {
        [1934] = "SET-Optionen der Sitzung oder Prozedur passen nicht (QUOTED_IDENTIFIER/ANSI_NULLS); Prozeduren mit "
            + "SET QUOTED_IDENTIFIER ON und SET ANSI_NULLS ON neu anlegen (init-database.sql erneut ausführen).",
        [18456] = "Anmeldung am SQL-Server abgelehnt; Login, Kennwort bzw. Dienstkonto und Standarddatenbank prüfen, "
            + "Ursache laut Status im Fehlerprotokoll des SQL-Servers.",
        [50001] = "Der Maschinenname ist bereits einer anderen Watcher-Instanz zugeordnet; Server-Eintrag und Bindung in "
            + "der Weboberfläche prüfen.",
        [50002] = "Watcher-Instanz für diesen Login unbekannt oder Server nicht aktiviert/gebunden; Server in der "
            + "Weboberfläche aktivieren und an den Login binden.",
        [50003] = "Die Freigabe gehört nicht zu dieser (aktivierten) Watcher-Instanz; Zuordnung der Freigaben prüfen.",
        [50004] = "Die Watcher-Instanz ist an einen anderen Datenbank-Login gebunden; Dienstkonto prüfen oder Bindung "
            + "durch einen Admin ändern lassen.",
        [50005] = "Server, Freigabe oder Maschinenname passen nicht zum aktivierten, an diesen Login gebundenen Server; "
            + "Aktivierung und Bindung prüfen.",
        [50006] = "Gemeldete SID weicht von der gespeicherten ab; Vorfall im AppAuditLog prüfen.",
        [50007] = "Watcher-Instanz bzw. Rechner ist nicht an diesen Login gebunden; ein Admin muss den Login zuordnen.",
        [50008] = "Unbekannter Server; Server-Id prüfen.",
        [50009] = "Der Maschinenname ist für den Watcher unveränderlich; Umbenennung durch einen Admin "
            + "(usp_Admin_RenameServer).",
        [50010] = "Ein EventKey ist bereits für einen anderen Server vergeben; Stapel abgewiesen, Konfiguration der "
            + "Watcher-Instanzen prüfen.",
        [50011] = "Der Login ist nicht Mitglied von role_watcher; Dienstkonto bzw. Login der Rolle role_watcher zuordnen.",
        [50012] = "Aufruf nur für role_webapp; der Watcher verwendet eine Admin-Prozedur oder den falschen Login.",
    };

    /// <summary>Deutscher Handlungshinweis für bekannte Fehlernummern, sonst <c>null</c>.</summary>
    public static string? Hint(int number) => Hints.GetValueOrDefault(number);

    /// <summary>Sucht die erste SQL-Fehlerangabe in der Ausnahme und ihren inneren Ausnahmen.</summary>
    public static ISqlErrorDetails? Find(Exception? ex)
    {
        for (var depth = 0; ex is not null && depth < 16; depth++)
        {
            switch (ex)
            {
                case SqlException sql:
                    return new SqlErrorDetails(sql.Number, sql.State, sql.Class, string.IsNullOrEmpty(sql.Procedure) ? null : sql.Procedure);
                case ISqlErrorDetails details:
                    return details;
                case AggregateException aggregate:
                    foreach (var inner in aggregate.InnerExceptions)
                    {
                        if (Find(inner) is { } found)
                            return found;
                    }
                    return null;
            }
            ex = ex.InnerException;
        }
        return null;
    }

    /// <summary>Formatiert die Fehlerangaben samt Hinweis, z. B. <c>SQL-Fehler 1934 (Status 1, Klasse 16, Prozedur …)</c>.</summary>
    public static string Format(ISqlErrorDetails details)
    {
        ArgumentNullException.ThrowIfNull(details);
        var text = string.Create(CultureInfo.InvariantCulture,
            $"SQL-Fehler {details.Number} (Status {details.State}, Klasse {details.Class}");
        if (!string.IsNullOrEmpty(details.Procedure))
            text += ", Prozedur " + details.Procedure;
        text += ")";
        return Hint(details.Number) is { } hint ? $"{text}: {hint}" : text;
    }

    /// <summary>Typname der Ausnahme, bei SQL-Fehlern ergänzt um <see cref="Format"/>; nie der Meldungstext.</summary>
    public static string Describe(Exception ex)
    {
        ArgumentNullException.ThrowIfNull(ex);
        var type = ex.GetType().Name;
        return Find(ex) is { } details ? $"{type}, {Format(details)}" : type;
    }
}
