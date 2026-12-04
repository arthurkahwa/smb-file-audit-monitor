namespace SmbFileAuditMonitor.ML.Tests;

/// <summary>
/// Deterministischer Generator synthetischer Ledger-Aktivität (fester Seed): normaler Bürobetrieb an Werktagen
/// und gezielte Ausreißer (Massenlöschung, nächtlicher Massenzugriff). Entwurf über Pedalpoint, korrigiert.
/// </summary>
internal static class SyntheticLedger
{
    /// <summary>Montag, 2. November 2026, 00:00 UTC – Beginn der Trainingshistorie.</summary>
    public static readonly DateTime Start = new(2026, 11, 2, 0, 0, 0, DateTimeKind.Utc);

    /// <summary>
    /// Normaler Betrieb: je Werktag und Subjekt 15–40 Ereignisse zwischen 07:30 und 17:30 UTC
    /// (08:30–18:30 Ortszeit), überwiegend Update/Create, wenige Löschungen.
    /// </summary>
    public static List<AuditActivity> Normal(int seed, DateTime startUtc, int days, int subjects = 20, long firstId = 1)
    {
        var rng = new Random(seed);
        var activities = new List<AuditActivity>();

        for (var day = 0; day < days; day++)
        {
            var date = startUtc.Date.AddDays(day);
            if (date.DayOfWeek is DayOfWeek.Saturday or DayOfWeek.Sunday)
                continue; // Wochenende: kein Betrieb

            for (var subject = 1; subject <= subjects; subject++)
            {
                var eventCount = rng.Next(15, 41);
                var shareId = subject % 3 + 1;
                for (var j = 0; j < eventCount; j++)
                {
                    var timestamp = DateTime.SpecifyKind(date, DateTimeKind.Utc).AddHours(7.5).AddSeconds(rng.NextDouble() * 36000);
                    var roll = rng.Next(100);
                    var action = roll < 55 ? "Update" : roll < 80 ? "Create" : roll < 90 ? "Rename" : "Delete";
                    var path = $@"\\fs01\projekte\p{subject}\plan{rng.Next(0, 201)}.dwg";
                    activities.Add(new AuditActivity(0, subject, shareId, action, path, timestamp));
                }
            }
        }

        // Stabil nach Zeit sortieren und fortlaufende Ids vergeben
        return activities.OrderBy(a => a.Timestamp)
            .Select((a, i) => a with { EventId = firstId + i })
            .ToList();
    }

    /// <summary>Gleichmäßig verteilte Serie von <paramref name="count"/> Ereignissen eines Subjekts.</summary>
    public static List<AuditActivity> Burst(long firstId, long subjectId, int shareId, string action, DateTime startUtc, int count, TimeSpan duration)
    {
        var step = count > 1 ? duration / (count - 1) : TimeSpan.Zero;
        return Enumerable.Range(0, count)
            .Select(i => new AuditActivity(firstId + i, subjectId, shareId, action, $@"\\fs01\projekte\p{subjectId}\datei{i}.docx", startUtc + step * i))
            .ToList();
    }
}
