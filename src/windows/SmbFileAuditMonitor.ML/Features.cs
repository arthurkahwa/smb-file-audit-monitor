using System.Globalization;

namespace SmbFileAuditMonitor.ML;

/// <summary>
/// Verhaltensprofil eines Subjekts (Spec Component 2.4), gelernt aus der Trainingshistorie: Anteil der Aktivität je
/// Ortsstunde, genutzte Freigaben und das übliche Serienniveau (95. Perzentil der Ereignisse bzw. Löschungen im Fenster).
/// Enthält nur das Pseudonym.
/// </summary>
internal sealed record SubjectProfile(long SubjectId, double[] HourShare, HashSet<int> Shares, double WindowP95, double DeleteWindowP95, int EventCount);

/// <summary>Alle Profile eines Modells plus ein Gesamtprofil für unbekannte Subjekte.</summary>
internal sealed record ProfileSet(Dictionary<long, SubjectProfile> Subjects, SubjectProfile Global);

/// <summary>Rohmerkmale eines Ereignisses im Kontext seines Subjekts.</summary>
internal readonly record struct ActivityContext(
    int WindowCount,
    int DeleteWindowCount,
    bool OffHours,
    bool Destructive,
    bool Sensitive,
    int LocalHour);

/// <summary>
/// Merkmalsgewinnung (Spec Component 2.1): je Ereignis Serienzähler des Subjekts im gleitenden Fenster
/// (<see cref="MlSettings.BurstWindowMinutes"/>), Tageszeit in Ortszeit, Aktionsart und Sensibilität des Ziels.
/// </summary>
internal sealed class FeatureExtractor
{
    /// <summary>Länge des Merkmalsvektors für das Modell.</summary>
    public const int VectorLength = 9;

    private readonly MlSettings _settings;
    private readonly BusinessCalendar _calendar;
    private readonly TimeSpan _window;
    private readonly HashSet<string> _extensions;
    private readonly string[] _keywords;

    public FeatureExtractor(MlSettings settings)
    {
        _settings = settings;
        _calendar = new BusinessCalendar(settings);
        _window = TimeSpan.FromMinutes(Math.Max(1, settings.BurstWindowMinutes));
        _extensions = new HashSet<string>(settings.SensitiveExtensions, StringComparer.OrdinalIgnoreCase);
        _keywords = [.. settings.SensitiveDirectoryKeywords.Where(k => !string.IsNullOrWhiteSpace(k)).Select(k => k.ToLowerInvariant())];
    }

    public MlSettings Settings => _settings;

    /// <summary>Destruktive Aktionen (höheres Grundrisiko).</summary>
    public static bool IsDestructive(string action) => action is "Delete" or "Rename" or "Move" or "PermissionChange";

    /// <summary>
    /// Berechnet die Rohmerkmale für <paramref name="targets"/>; <paramref name="context"/> liefert die vorangehenden Ereignisse
    /// derselben Subjekte (Ziele dürfen enthalten sein, Duplikate nach EventId werden ignoriert).
    /// </summary>
    public ActivityContext[] Extract(IEnumerable<AuditActivity> context, IReadOnlyList<AuditActivity> targets)
    {
        var bySubject = context.Concat(targets)
            .DistinctBy(a => a.EventId)
            .GroupBy(a => a.SubjectId)
            .ToDictionary(g => g.Key, g => new SubjectSeries(g.OrderBy(a => a.Timestamp).ThenBy(a => a.EventId).ToArray()));

        var result = new ActivityContext[targets.Count];
        for (var i = 0; i < targets.Count; i++)
        {
            var target = targets[i];
            var (count, deletes) = bySubject[target.SubjectId].Window(target, _window);
            result[i] = new ActivityContext(
                count,
                deletes,
                _calendar.IsOffHours(target.Timestamp),
                IsDestructive(target.Action),
                IsSensitive(target.FilePath),
                _calendar.ToLocal(target.Timestamp).Hour);
        }

        return result;
    }

    /// <summary>Merkmalsvektor für das Modell (log-skalierte Zähler, Abweichung vom eigenen Profil).</summary>
    public static float[] Vector(AuditActivity activity, ActivityContext c, ProfileSet profiles)
    {
        var known = profiles.Subjects.TryGetValue(activity.SubjectId, out var profile);
        profile ??= profiles.Global;
        var peak = profile.HourShare.Max();
        var hourRarity = peak <= 0 ? 1.0 : 1.0 - profile.HourShare[c.LocalHour] / peak;
        var shareNovelty = known && !profile.Shares.Contains(activity.ShareId) ? 1.0 : 0.0;

        return
        [
            c.OffHours ? 1f : 0f,
            (float)hourRarity,
            (float)shareNovelty,
            (float)Math.Log(1 + c.WindowCount),
            (float)Math.Log(1 + c.DeleteWindowCount),
            (float)Math.Max(0, Math.Log((1.0 + c.WindowCount) / (1.0 + profile.WindowP95))),
            (float)Math.Max(0, Math.Log((1.0 + c.DeleteWindowCount) / (1.0 + profile.DeleteWindowP95))),
            c.Destructive ? 1f : 0f,
            c.Sensitive ? 1f : 0f,
        ];
    }

    /// <summary>Baut die Profile aus der Historie (Merkmale über die gesamte Historie berechnet).</summary>
    public static ProfileSet BuildProfiles(IReadOnlyList<AuditActivity> history, ActivityContext[] contexts)
    {
        var rows = history.Select((a, i) => (Activity: a, Context: contexts[i])).ToList();
        var subjects = rows.GroupBy(r => r.Activity.SubjectId)
            .ToDictionary(g => g.Key, g => Profile(g.Key, [.. g]));
        return new ProfileSet(subjects, Profile(0, rows));
    }

    private static SubjectProfile Profile(long subjectId, List<(AuditActivity Activity, ActivityContext Context)> rows)
    {
        var hours = new double[24];
        foreach (var r in rows)
            hours[r.Context.LocalHour]++;
        for (var h = 0; h < 24; h++)
            hours[h] /= rows.Count;

        return new SubjectProfile(
            subjectId,
            hours,
            [.. rows.Select(r => r.Activity.ShareId)],
            Percentile(rows.Select(r => (double)r.Context.WindowCount), 0.95),
            Percentile(rows.Select(r => (double)r.Context.DeleteWindowCount), 0.95),
            rows.Count);
    }

    /// <summary>Perzentil (nächster Rang) einer Folge.</summary>
    internal static double Percentile(IEnumerable<double> values, double p)
    {
        var sorted = values.Order().ToArray();
        if (sorted.Length == 0)
            return 0;
        var index = (int)Math.Ceiling(p * sorted.Length) - 1;
        return sorted[Math.Clamp(index, 0, sorted.Length - 1)];
    }

    private bool IsSensitive(string path)
    {
        if (_extensions.Contains(Path.GetExtension(path)))
            return true;
        var segments = path.ToLower(CultureInfo.InvariantCulture).Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        // Nur Verzeichnissegmente (ohne Dateinamen) prüfen; ganze Segmente oder Teilwörter ab drei Zeichen
        return segments.Take(Math.Max(0, segments.Length - 1))
            .Any(s => _keywords.Any(k => s == k || (k.Length >= 3 && s.Contains(k, StringComparison.Ordinal))));
    }

    /// <summary>Zeitlich sortierte Ereignisse eines Subjekts mit Präfixsumme der Löschungen.</summary>
    private sealed class SubjectSeries
    {
        private readonly AuditActivity[] _items;
        private readonly int[] _deletePrefix;
        private readonly Dictionary<long, int> _index;

        public SubjectSeries(AuditActivity[] items)
        {
            _items = items;
            _deletePrefix = new int[items.Length + 1];
            _index = new Dictionary<long, int>(items.Length);
            for (var i = 0; i < items.Length; i++)
            {
                _deletePrefix[i + 1] = _deletePrefix[i] + (items[i].Action == "Delete" ? 1 : 0);
                _index[items[i].EventId] = i;
            }
        }

        /// <summary>Ereignisse und Löschungen im Fenster (t − Fenster, t], einschließlich des Ereignisses selbst.</summary>
        public (int Count, int Deletes) Window(AuditActivity target, TimeSpan window)
        {
            var end = _index[target.EventId];
            var from = target.Timestamp - window;
            int lo = 0, hi = end;
            while (lo < hi)
            {
                var mid = (lo + hi) / 2;
                if (_items[mid].Timestamp > from)
                    hi = mid;
                else
                    lo = mid + 1;
            }

            return (end - lo + 1, _deletePrefix[end + 1] - _deletePrefix[lo]);
        }
    }
}
