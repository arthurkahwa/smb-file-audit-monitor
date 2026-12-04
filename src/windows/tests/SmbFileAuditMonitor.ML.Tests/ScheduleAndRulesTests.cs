namespace SmbFileAuditMonitor.ML.Tests;

/// <summary>Zeitplan des Neutrainings, Geschäftszeiten in Ortszeit und Risikostufen-Abbildung.</summary>
public sealed class ScheduleAndRulesTests
{
    [Fact]
    public void Standardzeitplan_ist_Sonntag_4_Uhr_Ortszeit()
    {
        var schedule = new RetrainingSchedule("0 4 * * 0", new MlSettings().ResolveTimeZone());

        // Mittwoch, 2.12.2026, 12:00 UTC → Sonntag, 6.12.2026, 04:00 MEZ = 03:00 UTC
        var next = schedule.Next(new DateTimeOffset(2026, 12, 2, 12, 0, 0, TimeSpan.Zero));

        Assert.Equal(new DateTimeOffset(2026, 12, 6, 3, 0, 0, TimeSpan.Zero), next);
    }

    [Fact]
    public void Ungueltiger_Cron_Ausdruck_wird_abgelehnt()
    {
        Assert.Throws<ArgumentException>(() => new RetrainingSchedule("jeden Sonntag", TimeZoneInfo.Utc));
    }

    [Theory]
    [InlineData(2026, 12, 7, 6, 30, false)] // Montag 07:30 MEZ: Geschäftszeit
    [InlineData(2026, 12, 7, 5, 30, true)]  // Montag 06:30 MEZ: davor
    [InlineData(2026, 12, 7, 18, 0, true)]  // Montag 19:00 MEZ: danach
    [InlineData(2026, 7, 6, 16, 30, false)] // Montag 18:30 MESZ (Sommerzeit): Geschäftszeit
    [InlineData(2026, 12, 5, 10, 0, true)]  // Samstag
    public void Geschaeftszeiten_gelten_in_Ortszeit(int y, int m, int d, int h, int min, bool offHours)
    {
        var calendar = new BusinessCalendar(new MlSettings());

        Assert.Equal(offHours, calendar.IsOffHours(new DateTime(y, m, d, h, min, 0, DateTimeKind.Utc)));
    }

    [Theory]
    [InlineData(0.10, "Low", false)]
    [InlineData(0.49, "Low", false)]
    [InlineData(0.50, "Medium", false)]
    [InlineData(0.74, "Medium", false)]
    [InlineData(0.75, "High", true)]
    [InlineData(0.89, "High", true)]
    [InlineData(0.90, "Critical", true)]
    public void Risikostufe_folgt_dem_Score(double score, string level, bool suspicious)
    {
        Assert.Equal((level, suspicious), RiskLevels.FromScore(score, threshold: 0.75));
    }

    [Fact]
    public void Hoher_Schwellwert_haelt_die_Invariante_verdaechtig_gleich_High_oder_Critical()
    {
        Assert.Equal((RiskLevels.Medium, false), RiskLevels.FromScore(0.92, threshold: 0.95));
        Assert.Equal((RiskLevels.Critical, true), RiskLevels.FromScore(0.96, threshold: 0.95));
    }
}
