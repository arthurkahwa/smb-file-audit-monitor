using System.Globalization;
using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.ML;
using SmbFileAuditMonitor.Shared.Secrets;

namespace SmbFileAuditMonitor.WebApp.Ml;

/// <summary>Zustand des Bewertungsdienstes für <c>GET /api/ml/model-health</c> (ohne Personenbezug).</summary>
/// <param name="ScoringMode"><c>Model</c> (trainiertes Modell aktiv), <c>Baseline</c> (Regeln, Kaltstart) oder <c>Disabled</c>.</param>
/// <param name="ActiveModelVersion">Version, die in <c>FileAuditEventScores.ModelVersion</c> geschrieben wird.</param>
/// <param name="ModelTrainedOn">Trainingszeitpunkt des aktiven Modells.</param>
/// <param name="ModelTrainingEventCount">Trainingsereignisse des aktiven Modells.</param>
/// <param name="ModelTrainingAlertRate">Anteil der Trainingsereignisse über dem Schwellwert (Fehlalarm-Näherung).</param>
/// <param name="LastTrainingOn">Letzter Trainingsversuch.</param>
/// <param name="LastTrainingOutcome"><c>&lt;Auslöser&gt;: Trained</c>, <c>InsufficientData (n/min)</c> oder <c>Failed (Fehlertyp)</c>.</param>
/// <param name="NextRetrainOn">Nächster geplanter Trainingsversuch.</param>
/// <param name="RetrainPending">Manuelles Neutraining angefordert, noch nicht gelaufen.</param>
/// <param name="LastScoringRunOn">Letzter Bewertungslauf.</param>
/// <param name="LastScoredCount">Im letzten Lauf neu bewertete Ereignisse.</param>
/// <param name="ScoredSinceStart">Seit Dienststart bewertete Ereignisse.</param>
/// <param name="UnscoredBacklog">Unbewertete Ereignisse im Nachbewertungsfenster nach dem letzten Lauf.</param>
/// <param name="LastError">Fehlertyp des letzten fehlgeschlagenen Laufs (nie die Meldung).</param>
public sealed record MlHealthSnapshot(
    string ScoringMode,
    string ActiveModelVersion,
    DateTime? ModelTrainedOn,
    int? ModelTrainingEventCount,
    double? ModelTrainingAlertRate,
    DateTimeOffset? LastTrainingOn,
    string? LastTrainingOutcome,
    DateTimeOffset? NextRetrainOn,
    bool RetrainPending,
    DateTimeOffset? LastScoringRunOn,
    int LastScoredCount,
    long ScoredSinceStart,
    long? UnscoredBacklog,
    string? LastError);

/// <summary>Gemeinsamer Zustand von Dienst und Endpunkten (Singleton), inklusive Anforderung eines Neutrainings.</summary>
public sealed class MlRuntimeState
{
    private readonly Lock _gate = new();
    private MlHealthSnapshot _snapshot = new("Baseline", ActivityScorer.BaselineVersion, null, null, null, null, null, null, false, null, 0, 0, null, null);
    private TaskCompletionSource _signal = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Aktueller Stand.</summary>
    public MlHealthSnapshot Snapshot()
    {
        lock (_gate)
            return _snapshot;
    }

    /// <summary>Fordert ein Neutraining an; false, wenn bereits eines aussteht.</summary>
    public bool RequestRetrain()
    {
        lock (_gate)
        {
            if (_snapshot.RetrainPending)
                return false;
            _snapshot = _snapshot with { RetrainPending = true };
            _signal.TrySetResult();
            return true;
        }
    }

    /// <summary>Wartet auf eine Anforderung (für den Taktgeber des Dienstes).</summary>
    public Task WaitForRequestAsync(CancellationToken ct)
    {
        lock (_gate)
            return _signal.Task.WaitAsync(ct);
    }

    internal bool TakeRetrainRequest()
    {
        lock (_gate)
        {
            if (!_snapshot.RetrainPending)
                return false;
            _snapshot = _snapshot with { RetrainPending = false };
            _signal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            return true;
        }
    }

    internal void Update(Func<MlHealthSnapshot, MlHealthSnapshot> change)
    {
        lock (_gate)
            _snapshot = change(_snapshot);
    }
}

/// <summary>
/// Ablageort der Modelle (<see cref="MlSettings.ModelDirectory"/>): absolut wie konfiguriert, relativ ab dem Inhaltsverzeichnis;
/// leer: <c>%ProgramData%\SmbFileAuditMonitor\WebApp\ml-models</c> unter Windows, sonst <c>App_Data/ml-models</c>.
/// </summary>
public sealed class MlModelLocation(string? configured, string contentRoot)
{
    /// <summary>Aufgelöstes Verzeichnis.</summary>
    public string Directory { get; } = Resolve(configured, contentRoot);

    /// <summary>
    /// True, wenn <paramref name="path"/> ein absoluter lokaler Pfad echt unterhalb von <see cref="Directory"/> ist.
    /// Abgelehnt werden UNC-Pfade, relative Pfade und Pfade mit <c>.</c>/<c>..</c>-Segmenten (auch wenn sie zurückführen).
    /// </summary>
    public bool Contains(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal)
            || !Path.IsPathFullyQualified(path))
            return false;
        if (path.Split(['\\', '/']).Any(segment => segment is "." or ".."))
            return false;
        var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(Directory)) + Path.DirectorySeparatorChar;
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return Path.GetFullPath(path).StartsWith(root, comparison);
    }

    private static string Resolve(string? configured, string contentRoot)
    {
        if (!string.IsNullOrWhiteSpace(configured))
            return Path.IsPathRooted(configured) ? configured : Path.GetFullPath(Path.Combine(contentRoot, configured));
        return OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SmbFileAuditMonitor", "WebApp", "ml-models")
            : Path.Combine(contentRoot, "App_Data", "ml-models");
    }
}

/// <summary>
/// Ablauf von Bewertung und Training (Issue #32/#70), unabhängig vom Taktgeber testbar:
/// <list type="number">
/// <item>Start: aktives Modell aus <c>MlModelMetadata</c> laden; fehlt es (oder die Datei), gilt die Basislinie und ein Training ist sofort fällig.</item>
/// <item>Je Zyklus: fälliges oder angefordertes Training, danach alle unbewerteten Ereignisse stapelweise bewerten und in
///   <c>FileAuditEventScores</c> einfügen. Das Ledger <c>FileAuditEvents</c> wird nur gelesen.</item>
/// <item>Zu wenig Daten für ein Training: erneuter Versuch nach 24 Stunden, bis dahin Basislinie.</item>
/// </list>
/// </summary>
public sealed partial class MlScoringCoordinator(
    IMlScoringStore store,
    IOptionsMonitor<MlSettings> settings,
    MlModelLocation location,
    ISecretDirectoryGuard guard,
    MlRuntimeState state,
    TimeProvider time,
    ILogger<MlScoringCoordinator> log)
{
    /// <summary>Modellname in <c>MlModelMetadata</c>.</summary>
    public const string AnomalyModelName = "AnomalyDetection";

    /// <summary>Wartezeit bis zum nächsten Trainingsversuch im Kaltstart.</summary>
    public static readonly TimeSpan ColdStartRetry = TimeSpan.FromHours(24);

    /// <summary>Ereignisse, die jünger sind, werden noch nicht bewertet (laufende Transaktionen, Serienkontext).</summary>
    public static readonly TimeSpan Settle = TimeSpan.FromSeconds(5);

    /// <summary>Obergrenze der Stapel je Zyklus (Nachbewertung großer Rückstände verteilt sich auf mehrere Zyklen).</summary>
    public const int MaxBatchesPerCycle = 50;

    private AnomalyModel? _model;
    private DateTimeOffset _nextTraining;

    /// <summary>Lädt das aktive Modell und plant das nächste Training.</summary>
    public async Task InitializeAsync(CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var record = await store.GetActiveModelAsync(AnomalyModelName, ct).ConfigureAwait(false);
        AnomalyModel? model = null;
        if (record is not null && !location.Contains(record.ModelFilePath))
        {
            // Pfad außerhalb des Modellverzeichnisses (fremdes Verzeichnis, UNC, ..): nie laden
            LogModelPathRejected(log);
        }
        else if (record is not null)
        {
            try
            {
                guard.EnsureSecure(location.Directory);
                model = AnomalyModel.Load(record.ModelFilePath, record.ModelSha256 ?? string.Empty, record.MetaSha256 ?? string.Empty);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or InvalidOperationException or FormatException or System.Text.Json.JsonException)
            {
                LogModelLoadFailed(log, ex.GetType().Name);
            }
        }

        SetModel(model);
        _nextTraining = model is null ? now : NextScheduled(now);
        state.Update(s => s with { NextRetrainOn = _nextTraining });
    }

    /// <summary>Ein Zyklus: ggf. Training, dann Bewertung des Rückstands.</summary>
    public async Task RunCycleAsync(CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var manual = state.TakeRetrainRequest();
        if (manual || now >= _nextTraining)
            await TrainAsync(manual ? "Manual" : "Scheduled", ct).ConfigureAwait(false);

        await ScoreBacklogAsync(ct).ConfigureAwait(false);
    }

    private async Task TrainAsync(string trigger, CancellationToken ct)
    {
        var options = settings.CurrentValue;
        var now = time.GetUtcNow();
        string outcome;
        try
        {
            var history = await store.GetTrainingHistoryAsync(now.UtcDateTime.AddDays(-Math.Max(1, options.TrainingWindowDays)), Math.Max(1, options.MaxTrainingEvents), [.. options.ExcludedPathSegments], ct)
                .ConfigureAwait(false);
            var model = await Task.Run(() => new ModelTrainer(options).Train(history, now.UtcDateTime), ct).ConfigureAwait(false);
            if (model is null)
            {
                outcome = string.Create(CultureInfo.InvariantCulture, $"InsufficientData ({history.Count}/{options.MinTrainingEvents})");
                _nextTraining = _model is null ? now + ColdStartRetry : NextScheduled(now);
                LogInsufficient(log, history.Count, options.MinTrainingEvents);
            }
            else
            {
                // Verzeichnis geschützt anlegen bzw. prüfen (ACL: SYSTEM, Administratoren, App-Pool-Identität), sonst kein Speichern
                guard.EnsureSecure(location.Directory);
                var saved = model.Save(location.Directory);
                await store.RecordModelAsync(AnomalyModelName, model.TrainedOn, model.TrainingEventCount, 1.0 - model.TrainingAlertRate,
                    saved.ModelPath, saved.ModelSha256, saved.MetaSha256, ct).ConfigureAwait(false);
                SetModel(model);
                outcome = $"{trigger}: Trained";
                _nextTraining = NextScheduled(now);
                LogTrained(log, model.Version, model.TrainingEventCount, model.TrainingAlertRate);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Nur der Typ, nie die Meldung (könnte Pfade oder SQL-Werte enthalten); Basislinie bzw. bisheriges Modell bleibt aktiv
            outcome = $"Failed ({ex.GetType().Name})";
            _nextTraining = now + ColdStartRetry;
            LogTrainingFailed(log, ex.GetType().Name);
        }

        state.Update(s => s with { LastTrainingOn = now, LastTrainingOutcome = outcome, NextRetrainOn = _nextTraining });
    }

    private async Task ScoreBacklogAsync(CancellationToken ct)
    {
        var options = settings.CurrentValue;
        var scorer = new ActivityScorer(options, _model);
        var now = time.GetUtcNow().UtcDateTime;
        var notBefore = now.AddDays(-Math.Max(1, options.BackfillDays));
        var window = TimeSpan.FromMinutes(Math.Max(1, options.BurstWindowMinutes));
        var batchSize = Math.Clamp(options.ScoringBatchSize, 1, 5000);
        var scored = 0;

        for (var batch = 0; batch < MaxBatchesPerCycle; batch++)
        {
            var targets = await store.GetUnscoredAsync(notBefore, now - Settle, batchSize, ct).ConfigureAwait(false);
            if (targets.Count == 0)
                break;

            var subjects = targets.Select(t => t.SubjectId).Distinct().ToList();
            var context = await store.GetSubjectContextAsync(subjects, targets.Min(t => t.Timestamp) - window, targets.Max(t => t.Timestamp), ct)
                .ConfigureAwait(false);
            var scores = scorer.Score([.. context], targets);
            scored += await store.InsertScoresAsync(scores, now, ct).ConfigureAwait(false);
            if (targets.Count < batchSize)
                break;
        }

        var backlog = await store.CountUnscoredAsync(notBefore, ct).ConfigureAwait(false);
        state.Update(s => s with
        {
            LastScoringRunOn = time.GetUtcNow(),
            LastScoredCount = scored,
            ScoredSinceStart = s.ScoredSinceStart + scored,
            UnscoredBacklog = backlog,
            LastError = null,
        });
    }

    private void SetModel(AnomalyModel? model)
    {
        _model = model;
        state.Update(s => s with
        {
            ScoringMode = model is null ? "Baseline" : "Model",
            ActiveModelVersion = model?.Version ?? ActivityScorer.BaselineVersion,
            ModelTrainedOn = model?.TrainedOn,
            ModelTrainingEventCount = model?.TrainingEventCount,
            ModelTrainingAlertRate = model?.TrainingAlertRate,
        });
    }

    private DateTimeOffset NextScheduled(DateTimeOffset now)
    {
        var options = settings.CurrentValue;
        try
        {
            return new RetrainingSchedule(options.RetrainingScheduleCron, options.ResolveTimeZone()).Next(now) ?? now + TimeSpan.FromDays(7);
        }
        catch (ArgumentException)
        {
            LogInvalidCron(log);
            return now + TimeSpan.FromDays(7);
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "ML: aktives Modell nicht ladbar ({ErrorType}), Basislinie aktiv, Neutraining folgt.")]
    private static partial void LogModelLoadFailed(ILogger logger, string errorType);

    [LoggerMessage(Level = LogLevel.Warning, Message = "ML: Pfad des aktiven Modells liegt außerhalb von MlSettings:ModelDirectory und wird nicht geladen; Basislinie aktiv, Neutraining folgt.")]
    private static partial void LogModelPathRejected(ILogger logger);

    [LoggerMessage(Level = LogLevel.Information, Message = "ML: zu wenig Trainingsdaten ({Count} von mindestens {Min}), Basislinie bleibt aktiv.")]
    private static partial void LogInsufficient(ILogger logger, int count, int min);

    [LoggerMessage(Level = LogLevel.Information, Message = "ML: Modell {Version} trainiert ({Count} Ereignisse, Alarmquote im Training {AlertRate:P2}).")]
    private static partial void LogTrained(ILogger logger, string version, int count, double alertRate);

    [LoggerMessage(Level = LogLevel.Error, Message = "ML: Training fehlgeschlagen ({ErrorType}), bisheriger Stand bleibt aktiv.")]
    private static partial void LogTrainingFailed(ILogger logger, string errorType);

    [LoggerMessage(Level = LogLevel.Error, Message = "ML: ungültiger Cron-Ausdruck in MlSettings:RetrainingScheduleCron, wöchentliches Neutraining ersatzweise.")]
    private static partial void LogInvalidCron(ILogger logger);
}
