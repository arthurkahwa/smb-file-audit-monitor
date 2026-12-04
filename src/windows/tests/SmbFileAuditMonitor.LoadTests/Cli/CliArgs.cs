using System.Globalization;

namespace SmbFileAuditMonitor.LoadTests.Cli;

/// <summary>Einfache Argumentliste <c>befehl --name wert --schalter</c>; Werte auch aus Umgebungsvariablen <c>LOAD_NAME</c>.</summary>
internal sealed class CliArgs
{
    private readonly Dictionary<string, List<string>> _values = new(StringComparer.OrdinalIgnoreCase);

    public CliArgs(IReadOnlyList<string> args)
    {
        Command = args.Count > 0 && !args[0].StartsWith("--", StringComparison.Ordinal) ? args[0].ToLowerInvariant() : "help";
        for (var i = Command == "help" ? 0 : 1; i < args.Count; i++)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal))
            {
                throw new ArgumentException($"Unerwartetes Argument '{args[i]}'.");
            }

            var name = args[i][2..];
            var value = i + 1 < args.Count && !args[i + 1].StartsWith("--", StringComparison.Ordinal) ? args[++i] : "true";
            if (!_values.TryGetValue(name, out var list))
            {
                _values[name] = list = [];
            }

            list.Add(value);
        }
    }

    public string Command { get; }

    public string? Get(string name) =>
        _values.TryGetValue(name, out var list) ? list[^1]
        : Environment.GetEnvironmentVariable("LOAD_" + name.Replace('-', '_').ToUpperInvariant()) is { Length: > 0 } env ? env : null;

    public IReadOnlyList<string> GetAll(string name) => _values.TryGetValue(name, out var list) ? list : [];

    public string Require(string name) => Get(name) ?? throw new ArgumentException($"--{name} fehlt.");

    public double Double(string name, double fallback) =>
        Get(name) is { } v ? double.Parse(v, CultureInfo.InvariantCulture) : fallback;

    public int Int(string name, int fallback) => Get(name) is { } v ? int.Parse(v, CultureInfo.InvariantCulture) : fallback;

    public bool Flag(string name) => string.Equals(Get(name), "true", StringComparison.OrdinalIgnoreCase);

    /// <summary>Dauer als <c>90s</c>, <c>15m</c>, <c>2h</c> oder TimeSpan-Text.</summary>
    public TimeSpan Duration(string name, TimeSpan fallback) => Get(name) is { } v ? ParseDuration(v) : fallback;

    public static TimeSpan ParseDuration(string text)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(text);
        var unit = text[^1];
        if (char.IsLetter(unit))
        {
            var number = double.Parse(text[..^1], CultureInfo.InvariantCulture);
            return unit switch
            {
                's' => TimeSpan.FromSeconds(number),
                'm' => TimeSpan.FromMinutes(number),
                'h' => TimeSpan.FromHours(number),
                _ => throw new ArgumentException($"Unbekannte Zeiteinheit in '{text}'."),
            };
        }

        return TimeSpan.Parse(text, CultureInfo.InvariantCulture);
    }
}
