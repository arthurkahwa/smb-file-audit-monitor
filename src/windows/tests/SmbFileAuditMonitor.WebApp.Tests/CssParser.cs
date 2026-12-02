using System.Globalization;
using System.Text.RegularExpressions;

namespace SmbFileAuditMonitor.WebApp.Tests;

/// <summary>Eine CSS-Deklaration mit ihrem Selektor und dem umgebenden At-Rule-Kontext.</summary>
public sealed record CssDeclaration(string Context, string Selector, string Property, string Value)
{
    /// <summary>Custom Property (Design-Token)?</summary>
    public bool IsToken => Property.StartsWith("--", StringComparison.Ordinal);
}

/// <summary>
/// Minimaler CSS-Parser für Tests: entfernt Kommentare, steigt in @media/@keyframes ab
/// und liefert alle Deklarationen flach. Genügt für theme.css (keine data:-URIs, keine
/// Semikolons in Werten).
/// </summary>
public static partial class CssParser
{
    [GeneratedRegex(@"/\*.*?\*/", RegexOptions.Singleline)]
    private static partial Regex Comment();

    public static IReadOnlyList<CssDeclaration> Parse(string css)
    {
        ArgumentNullException.ThrowIfNull(css);
        var result = new List<CssDeclaration>();
        var clean = Comment().Replace(css, string.Empty);
        var pos = 0;
        ParseBlock(clean, ref pos, string.Empty, result);
        return result;
    }

    /// <summary>Liefert die Custom Properties exakt eines Selektors (ohne At-Rule-Kontext).</summary>
    public static IReadOnlyDictionary<string, string> Tokens(IEnumerable<CssDeclaration> declarations, string selector) =>
        declarations
            .Where(d => d.IsToken && d.Context.Length == 0 && d.Selector == selector)
            .GroupBy(d => d.Property)
            .ToDictionary(g => g.Key, g => g.Last().Value);

    private static void ParseBlock(string css, ref int pos, string context, List<CssDeclaration> sink)
    {
        while (pos < css.Length)
        {
            var open = css.IndexOf('{', pos);
            var close = css.IndexOf('}', pos);
            if (close >= 0 && (open < 0 || close < open))
            {
                // Ende des umgebenden At-Rule-Blocks
                pos = close + 1;
                return;
            }
            if (open < 0)
            {
                pos = css.Length;
                return;
            }

            var prelude = Normalize(css[pos..open]);
            pos = open + 1;

            if (prelude.StartsWith('@'))
            {
                ParseBlock(css, ref pos, context.Length == 0 ? prelude : context + " " + prelude, sink);
                continue;
            }

            var end = css.IndexOf('}', pos);
            if (end < 0)
            {
                throw new FormatException("Unvollständiger CSS-Block nach Selektor: " + prelude);
            }
            var body = css[pos..end];
            pos = end + 1;

            foreach (var raw in body.Split(';'))
            {
                var colon = raw.IndexOf(':', StringComparison.Ordinal);
                if (colon < 0)
                {
                    continue;
                }
                var property = raw[..colon].Trim();
                var value = Normalize(raw[(colon + 1)..]);
                if (property.Length > 0)
                {
                    sink.Add(new CssDeclaration(context, prelude, property, value));
                }
            }
        }
    }

    private static string Normalize(string s) => string.Join(' ', s.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
}

/// <summary>WCAG-2.1-Kontrastberechnung für #rrggbb-Farben.</summary>
public static class Wcag
{
    public static double RelativeLuminance(string hex)
    {
        ArgumentNullException.ThrowIfNull(hex);
        var h = hex.TrimStart('#');
        if (h.Length != 6)
        {
            throw new FormatException("Nur #rrggbb wird unterstützt: " + hex);
        }
        static double Channel(string part)
        {
            var c = int.Parse(part, NumberStyles.HexNumber, CultureInfo.InvariantCulture) / 255.0;
            return c <= 0.04045 ? c / 12.92 : Math.Pow((c + 0.055) / 1.055, 2.4);
        }
        return 0.2126 * Channel(h[..2]) + 0.7152 * Channel(h[2..4]) + 0.0722 * Channel(h[4..6]);
    }

    public static double ContrastRatio(string foreground, string background)
    {
        var a = RelativeLuminance(foreground);
        var b = RelativeLuminance(background);
        return (Math.Max(a, b) + 0.05) / (Math.Min(a, b) + 0.05);
    }
}
