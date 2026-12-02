using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing;

namespace SmbFileAuditMonitor.WebApp.Tests;

/// <summary>theme.css (Spec Component 4b, Component 12.4): Tokens, Farbsemantik, Kontraste.</summary>
public sealed partial class ThemeCssTests(WebApplicationFactory<Program> factory) : IClassFixture<WebApplicationFactory<Program>>
{
    private const string Dark = ":root";
    private const string Light = "[data-theme=\"light\"]";

    /// <summary>Farb-Tokens laut Spec-Tabelle Component 4b.</summary>
    public static TheoryData<string> ColorTokens => new(
        "--bg", "--surface", "--surface-2", "--elev", "--border", "--border-soft",
        "--text", "--muted", "--faint", "--accent", "--accent-ink", "--accent-soft",
        "--err", "--warn", "--info", "--debug", "--err-bg", "--warn-bg", "--info-bg", "--debug-bg");

    private async Task<IReadOnlyList<CssDeclaration>> LoadAsync()
    {
        using var client = factory.CreateClient();
        var css = await client.GetStringAsync(new Uri("/css/theme.css", UriKind.Relative));
        return CssParser.Parse(css);
    }

    [GeneratedRegex(@"^#[0-9a-f]{6}$")]
    private static partial Regex HexColor();

    // Farbliterale: Hex, Farbfunktionen und benannte Farben (außer transparent/currentColor)
    [GeneratedRegex(@"#[0-9a-fA-F]{3,8}\b|\b(rgba?|hsla?|hwb|lab|lch|oklab|oklch)\(|\b(white|black|red|green|blue|gray|grey|orange|yellow|purple|teal|navy|silver|maroon|lime|aqua|fuchsia|olive|pink|cyan|magenta)\b", RegexOptions.IgnoreCase)]
    private static partial Regex ColorLiteral();

    [Theory]
    [MemberData(nameof(ColorTokens))]
    public async Task Beide_Themes_definieren_jedes_Farbtoken_als_Hexwert(string token)
    {
        var css = await LoadAsync();

        foreach (var selector in new[] { Dark, Light })
        {
            var tokens = CssParser.Tokens(css, selector);
            Assert.True(tokens.TryGetValue(token, out var value), $"{token} fehlt in {selector}.");
            Assert.Matches(HexColor(), value);
        }
    }

    [Fact]
    public async Task Hell_ueberschreibt_genau_die_Tokens_des_dunklen_Themes_ausser_Schriften()
    {
        var css = await LoadAsync();
        var dark = CssParser.Tokens(css, Dark).Keys.Except(["--mono", "--sans"]).Order().ToArray();
        var light = CssParser.Tokens(css, Light).Keys.Order().ToArray();

        Assert.Equal(dark, light);
        Assert.Contains("--mono", CssParser.Tokens(css, Dark).Keys);
        Assert.Contains("--sans", CssParser.Tokens(css, Dark).Keys);
    }

    [Fact]
    public async Task Keine_hart_codierten_Farben_ausserhalb_der_Token_Definitionen()
    {
        var css = await LoadAsync();

        var offenders = css
            .Where(d => !(d.IsToken && d.Context.Length == 0 && d.Selector is Dark or Light))
            .Where(d => ColorLiteral().IsMatch(d.Value))
            .Select(d => $"{d.Context} {d.Selector} {{ {d.Property}: {d.Value} }}".Trim())
            .ToList();

        Assert.Empty(offenders);
    }

    [Fact]
    public async Task Token_Definitionen_nur_in_den_beiden_Theme_Bloecken()
    {
        var css = await LoadAsync();
        var stray = css.Where(d => d.IsToken && !(d.Context.Length == 0 && d.Selector is Dark or Light)).ToList();
        Assert.Empty(stray);
    }

    [Theory]
    [InlineData(".b-Create", "--accent", "--accent-soft")]
    [InlineData(".b-Update", "--info", "--info-bg")]
    [InlineData(".b-Delete", "--err", "--err-bg")]
    [InlineData(".b-Rename", "--warn", "--warn-bg")]
    [InlineData(".b-Low", "--debug", "--debug-bg")]
    [InlineData(".b-Medium", "--warn", "--warn-bg")]
    [InlineData(".b-High", "--err", "--err-bg")]
    [InlineData(".b-Critical", "--err", "--err-bg")]
    public async Task Badges_folgen_der_festen_Farbsemantik(string selector, string fg, string bg)
    {
        var css = await LoadAsync();
        var decls = css.Where(d => d.Context.Length == 0 && d.Selector == selector).ToList();

        Assert.Contains(decls, d => d.Property == "color" && d.Value == $"var({fg})");
        Assert.Contains(decls, d => d.Property == "background" && d.Value == $"var({bg})");
    }

    [Theory]
    [InlineData("tr.row.lvl-Low", "--debug")]
    [InlineData("tr.row.lvl-Medium", "--warn")]
    [InlineData("tr.row.lvl-High", "--err")]
    [InlineData("tr.row.lvl-Critical", "--err")]
    public async Task Zeilenkante_traegt_die_Risikofarbe(string selector, string token)
    {
        var css = await LoadAsync();
        Assert.Contains(css, d => d.Selector == selector && d.Property == "border-left-color" && d.Value == $"var({token})");
    }

    [Fact]
    public async Task Nur_der_Critical_Punkt_pulsiert_und_reduzierte_Bewegung_wird_respektiert()
    {
        var css = await LoadAsync();

        Assert.Contains(css, d => d.Selector == ".b-Critical .bd" && d.Property == "animation" && d.Value.StartsWith("critdot", StringComparison.Ordinal));
        Assert.DoesNotContain(css, d => d.Selector == ".b-High .bd" && d.Property == "animation");
        Assert.Contains(css, d => d.Context.Contains("prefers-reduced-motion", StringComparison.Ordinal) && d.Property == "animation");
    }

    [Theory]
    [InlineData("body", "--sans")]
    [InlineData(".badge", "--mono")]
    [InlineData(".c-path,.c-user", "--mono")]
    [InlineData(".c-time", "--mono")]
    [InlineData(".score", "--mono")]
    public async Task Monospace_fuer_Daten_Sans_fuer_Chrome(string selector, string font)
    {
        var css = await LoadAsync();
        Assert.Contains(css, d => d.Selector == selector && d.Property == "font-family" && d.Value == $"var({font})");
    }

    /// <summary>Text-/Hintergrundpaare, die in theme.css tatsächlich als normaler Text vorkommen.</summary>
    public static TheoryData<string, string, string> TextPairs()
    {
        var data = new TheoryData<string, string, string>();
        string[] themes = [Dark, Light];
        string[] surfaces = ["--bg", "--surface", "--surface-2"];
        string[] texts = ["--text", "--muted", "--faint", "--accent", "--err", "--warn", "--info", "--debug"];
        foreach (var theme in themes)
        {
            foreach (var fg in texts)
            {
                foreach (var bg in surfaces)
                {
                    data.Add(theme, fg, bg);
                }
            }
            data.Add(theme, "--accent", "--accent-soft");
            data.Add(theme, "--accent-ink", "--accent");
            data.Add(theme, "--info", "--info-bg");
            data.Add(theme, "--err", "--err-bg");
            data.Add(theme, "--warn", "--warn-bg");
            data.Add(theme, "--debug", "--debug-bg");
            data.Add(theme, "--text", "--err-bg");
            data.Add(theme, "--text", "--warn-bg");
            data.Add(theme, "--text", "--debug-bg");
            data.Add(theme, "--text", "--accent-soft");
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(TextPairs))]
    public async Task Kontrast_erfuellt_WCAG_AA_fuer_normalen_Text(string theme, string foreground, string background)
    {
        var css = await LoadAsync();
        var tokens = CssParser.Tokens(css, theme);

        var ratio = Wcag.ContrastRatio(tokens[foreground], tokens[background]);

        Assert.True(ratio >= 4.5, $"{theme}: {foreground} auf {background} = {ratio:F2}:1 (< 4.5:1)");
    }

    [Theory]
    [InlineData("#000000", "#ffffff", 21.0)]
    [InlineData("#ffffff", "#ffffff", 1.0)]
    [InlineData("#777777", "#ffffff", 4.48)]
    public void Kontrastformel_stimmt_mit_WCAG_Referenzwerten_ueberein(string a, string b, double expected)
    {
        Assert.Equal(expected, Wcag.ContrastRatio(a, b), 2);
    }
}
