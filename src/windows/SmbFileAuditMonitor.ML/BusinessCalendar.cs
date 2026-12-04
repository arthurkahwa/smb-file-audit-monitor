using Cronos;

namespace SmbFileAuditMonitor.ML;

/// <summary>Geschäftszeiten in Ortszeit (<see cref="MlSettings.TimeZoneId"/>), Wochenende gilt immer als außerhalb.</summary>
public sealed class BusinessCalendar
{
    private readonly TimeZoneInfo _zone;
    private readonly int _start;
    private readonly int _end;

    /// <summary>Erzeugt den Kalender aus den Einstellungen.</summary>
    public BusinessCalendar(MlSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        _zone = settings.ResolveTimeZone();
        _start = settings.BusinessHoursStart;
        _end = settings.BusinessHoursEnd;
    }

    /// <summary>Ortszeit eines UTC-Zeitpunkts.</summary>
    public DateTime ToLocal(DateTime utc) => TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), _zone);

    /// <summary>True außerhalb der Geschäftszeit oder am Wochenende.</summary>
    public bool IsOffHours(DateTime utc)
    {
        var local = ToLocal(utc);
        return local.DayOfWeek is DayOfWeek.Saturday or DayOfWeek.Sunday || local.Hour < _start || local.Hour >= _end;
    }
}

/// <summary>Zeitplan des Neutrainings aus einem 5-Feld-Cron-Ausdruck in Ortszeit.</summary>
public sealed class RetrainingSchedule
{
    private readonly CronExpression _expression;
    private readonly TimeZoneInfo _zone;

    /// <summary>Parst den Ausdruck; ungültige Ausdrücke werfen <see cref="ArgumentException"/>.</summary>
    public RetrainingSchedule(string cron, TimeZoneInfo zone)
    {
        ArgumentNullException.ThrowIfNull(zone);
        try
        {
            _expression = CronExpression.Parse(cron ?? string.Empty);
        }
        catch (CronFormatException ex)
        {
            throw new ArgumentException($"Ungültiger Cron-Ausdruck für das Neutraining: '{cron}'.", nameof(cron), ex);
        }

        _zone = zone;
    }

    /// <summary>Nächster Termin nach <paramref name="after"/> (UTC-Offset 0), null wenn keiner existiert.</summary>
    public DateTimeOffset? Next(DateTimeOffset after) =>
        _expression.GetNextOccurrence(after, _zone)?.ToUniversalTime();
}
