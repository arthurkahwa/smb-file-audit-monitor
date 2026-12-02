using System.Collections.Frozen;
using System.Text.RegularExpressions;
using Serilog;

namespace SmbFileAuditMonitor.Shared.Logging;

/// <summary>
/// Serilog-Policy gegen Klaridentität unterhalb der Audit-Grenze (Spec 10.9): Benutzername und SID werden
/// in keiner Log-Ausgabe gerendert, geloggt wird ausschließlich die <c>SubjectId</c>.
/// </summary>
/// <remarks>
/// Zwei Stufen: Eine Destrukturierungsregel ersetzt <c>SubjectIdentity</c> und deren Träger bei <c>{@…}</c>;
/// ein Enricher durchsucht anschließend alle Properties (auch <c>{…}</c>, <c>{$…}</c> und LogContext) nach
/// Identitätstypen, SIDs und <c>DOMÄNE\benutzer</c>-Mustern.
/// Nicht abgedeckt: Literaltext im Message-Template und <c>LogEvent.Exception</c> – beides darf vom Aufrufer
/// keine Identität enthalten.
/// </remarks>
public static partial class IdentityRedaction
{
    /// <summary>Ersatzwert für geschwärzte Identitäten.</summary>
    public const string Placeholder = "[geschwärzt]";

    /// <summary>Property-Namen, deren skalare Werte unabhängig vom Inhalt vollständig geschwärzt werden.</summary>
    internal static readonly FrozenSet<string> IdentityPropertyNames =
        new[] { "User", "UserName", "Account", "Sid", "Subject" }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Benutzer- bzw. Domänen-SIDs mit mindestens vier Subautoritäten (<c>S-1-5-21-…</c>, Entra <c>S-1-12-1-…</c>),
    /// auch kleingeschrieben oder an Buchstaben angeklebt. Well-known-SIDs wie <c>S-1-5-18</c> (SYSTEM) oder
    /// <c>S-1-5-32-544</c> bleiben lesbar.
    /// </summary>
    [GeneratedRegex(@"(?<![\d-])S-1-\d+(?:-\d+){3,}(?!\d)", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex SidPattern();

    /// <summary>
    /// Gesamter Wert hat die Form <c>DOMÄNE\benutzer</c>; der Benutzerteil reicht bis zum Ende und darf
    /// Leerzeichen enthalten, aber keine in AD reservierten Trennzeichen.
    /// </summary>
    [GeneratedRegex(@"^\s*[\p{L}\p{N}][\p{L}\p{N}._-]{0,62}\\[^\\/\[\]:;|=,+*?<>""\r\n]+$", RegexOptions.CultureInvariant)]
    private static partial Regex DomainUserValuePattern();

    /// <summary>
    /// <c>DOMÄNE\benutzer</c> als Token im Fließtext: kein Pfadsegment davor (<c>\</c>, <c>:</c>, <c>/</c>) und
    /// kein weiteres Segment danach; der Benutzerteil endet an einem AD-Trennzeichen oder Leerraum.
    /// Lässt <c>D:\Shares\…</c>, UNC-Pfade und mehrstufige relative Pfade unberührt; zweistufige relative
    /// Pfade (<c>Ordner\Datei</c>) werden bewusst mitgeschwärzt (fail-safe).
    /// </summary>
    [GeneratedRegex(
        @"(?<![\\:/\p{L}\p{N}._$-])[\p{L}\p{N}][\p{L}\p{N}._-]{0,62}\\[^\\/\[\]:;|=,+*?<>""\s]+(?=[/\[\]:;|=,+*?<>""\s]|$)",
        RegexOptions.CultureInvariant)]
    private static partial Regex DomainUserTokenPattern();

    /// <summary>UPN bzw. E-Mail-förmige Anmeldenamen (<c>benutzer@domäne.tld</c>).</summary>
    [GeneratedRegex(@"(?<![\p{L}\p{N}._%+'-])[\p{L}\p{N}._%+'-]+@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+", RegexOptions.CultureInvariant)]
    private static partial Regex UpnPattern();

    /// <summary>Ersetzt SIDs, UPNs und <c>DOMÄNE\benutzer</c> in einem Text durch <see cref="Placeholder"/>.</summary>
    public static string RedactText(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (DomainUserValuePattern().IsMatch(text))
            return Placeholder;
        var redacted = SidPattern().Replace(text, Placeholder);
        redacted = UpnPattern().Replace(redacted, Placeholder);
        return DomainUserTokenPattern().Replace(redacted, Placeholder);
    }

    /// <summary>
    /// Aktiviert die Schwärzung. Nach allen anderen <c>Enrich.*</c>-Aufrufen (z. B. <c>FromLogContext</c>)
    /// anwenden, da Serilog Enricher in Konfigurationsreihenfolge ausführt.
    /// </summary>
    public static LoggerConfiguration WithIdentityRedaction(this LoggerConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        return configuration
            .Destructure.With(new IdentityDestructuringPolicy())
            .Enrich.With(new IdentityRedactionEnricher());
    }
}
