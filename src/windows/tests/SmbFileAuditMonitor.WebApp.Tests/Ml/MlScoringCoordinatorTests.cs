using Microsoft.Extensions.Logging.Abstractions;
using SmbFileAuditMonitor.ML;
using SmbFileAuditMonitor.Shared.Secrets;
using SmbFileAuditMonitor.WebApp.Ml;
using SmbFileAuditMonitor.WebApp.Tests.Support;

namespace SmbFileAuditMonitor.WebApp.Tests.Ml;

/// <summary>Bewertungs- und Trainingsablauf der Web-App (Issue #70) gegen einen Speicher-Fake.</summary>
public sealed class MlScoringCoordinatorTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 2, 12, 0, 0, TimeSpan.Zero); // Mittwoch
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sfam-mlc-" + Guid.NewGuid().ToString("N"));
    private readonly FakeMlStore _store = new();
    private readonly MlRuntimeState _state = new();
    private readonly FixedTime _time = new(Now);
    private readonly RecordingGuard _guard = new();

    public void Dispose()
    {
        if (Directory.Exists(_dir))
            Directory.Delete(_dir, recursive: true);
    }

    private MlSettings Settings(int minTraining = 2000) => new()
    {
        MinTrainingEvents = minTraining,
        ModelDirectory = _dir,
        ScoringBatchSize = 300,
    };

    private MlScoringCoordinator Coordinator(MlSettings settings, MlRuntimeState? state = null) =>
        new(_store, new TestOptionsMonitor<MlSettings>(settings), new MlModelLocation(settings.ModelDirectory, Path.GetTempPath()), _guard,
            state ?? _state, _time, NullLogger<MlScoringCoordinator>.Instance);

    private async Task<ActiveModelRecord> TrainedAsync()
    {
        for (var d = 1; d <= 21; d++)
            _store.Add(Workday(Now.UtcDateTime.Date.AddDays(-d), subjects: 10, seed: d));
        var coordinator = Coordinator(Settings());
        await coordinator.InitializeAsync(CancellationToken.None);
        await coordinator.RunCycleAsync(CancellationToken.None);
        return Assert.Single(_store.Models);
    }

    [Fact]
    public async Task Modellverzeichnis_wird_vor_dem_Speichern_geschuetzt_angelegt()
    {
        var model = await TrainedAsync();

        Assert.Contains(_dir, _guard.Secured);
        Assert.Matches("^[0-9a-f]{64}$", model.ModelSha256);
        Assert.Matches("^[0-9a-f]{64}$", model.MetaSha256);
    }

    [Fact]
    public async Task Unsicheres_Modellverzeichnis_verhindert_Training_und_Laden()
    {
        for (var d = 1; d <= 21; d++)
            _store.Add(Workday(Now.UtcDateTime.Date.AddDays(-d), subjects: 10, seed: d));
        _guard.Refuse = true;
        var coordinator = Coordinator(Settings());

        await coordinator.InitializeAsync(CancellationToken.None);
        await coordinator.RunCycleAsync(CancellationToken.None);

        Assert.Empty(_store.Models);
        Assert.Equal("Baseline", _state.Snapshot().ScoringMode);
        Assert.Equal("Failed (InvalidOperationException)", _state.Snapshot().LastTrainingOutcome);
        Assert.NotEmpty(_store.Scores); // Basislinie bewertet weiter
    }

    [Fact]
    public async Task Manipuliertes_Modell_wird_beim_Neustart_verworfen()
    {
        var model = await TrainedAsync();
        File.AppendAllText(model.ModelFilePath, "manipuliert");

        var restarted = new MlRuntimeState();
        await Coordinator(Settings(), restarted).InitializeAsync(CancellationToken.None);

        Assert.Equal("Baseline", restarted.Snapshot().ScoringMode);
        Assert.Equal(Now, restarted.Snapshot().NextRetrainOn); // sofortiges Neutraining
    }

    [Theory]
    [InlineData("ausserhalb")]
    [InlineData("unc")]
    [InlineData("punktpunkt")]
    public async Task Modellpfad_ausserhalb_des_Modellverzeichnisses_wird_nicht_geladen(string kind)
    {
        var model = await TrainedAsync();
        var outside = Path.Combine(Path.GetTempPath(), "sfam-fremd-" + Guid.NewGuid().ToString("N"));
        string path;
        switch (kind)
        {
            case "ausserhalb":
                // Gültiges Modell samt passender Prüfsummen, aber außerhalb des konfigurierten Verzeichnisses
                Directory.CreateDirectory(outside);
                foreach (var f in Directory.GetFiles(Path.GetDirectoryName(model.ModelFilePath)!))
                    File.Copy(f, Path.Combine(outside, Path.GetFileName(f)));
                path = Path.Combine(outside, "model.zip");
                break;
            case "unc":
                path = @"\\angreifer\share\model.zip";
                break;
            default:
                path = Path.Combine(_dir, "..", Path.GetFileName(_dir), Path.GetFileName(Path.GetDirectoryName(model.ModelFilePath)!), "model.zip");
                break;
        }

        _store.Models.Add(model with { Id = 99, ModelFilePath = path });
        var restarted = new MlRuntimeState();
        await Coordinator(Settings(), restarted).InitializeAsync(CancellationToken.None);

        Assert.Equal("Baseline", restarted.Snapshot().ScoringMode);
        if (Directory.Exists(outside))
            Directory.Delete(outside, recursive: true);
    }

    [Theory]
    [InlineData(@"\\server\share\m\model.zip", false)]
    [InlineData("//server/share/model.zip", false)]
    [InlineData("relativ/model.zip", false)]
    public void Modellpfad_Pruefung_lehnt_UNC_und_relative_Pfade_ab(string path, bool expected)
    {
        Assert.Equal(expected, new MlModelLocation(_dir, Path.GetTempPath()).Contains(path));
    }

    [Fact]
    public void Modellpfad_Pruefung_akzeptiert_nur_Dateien_unterhalb_des_Verzeichnisses()
    {
        var location = new MlModelLocation(_dir, Path.GetTempPath());

        Assert.True(location.Contains(Path.Combine(_dir, "kmeans-v1-x", "model.zip")));
        Assert.False(location.Contains(Path.Combine(_dir, "..", "x", "model.zip")));
        Assert.False(location.Contains(_dir + "-nachbar" + Path.DirectorySeparatorChar + "model.zip"));
        Assert.False(location.Contains(Path.Combine(_dir, "model.zip").Replace(Path.DirectorySeparatorChar + "model.zip", Path.DirectorySeparatorChar + ".." + Path.DirectorySeparatorChar + "model.zip", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Kaltstart_bewertet_mit_Basislinie_und_prueft_taeglich_erneut()
    {
        _store.Add(Workday(Now.UtcDateTime.Date.AddDays(-1), subjects: 3, seed: 1));
        var coordinator = Coordinator(Settings(minTraining: 100_000));

        await coordinator.InitializeAsync(CancellationToken.None);
        await coordinator.RunCycleAsync(CancellationToken.None);

        Assert.Equal(_store.Events.Count, _store.Scores.Count);
        Assert.All(_store.Scores.Values, s => Assert.Equal(ActivityScorer.BaselineVersion, s.ModelVersion));
        var health = _state.Snapshot();
        Assert.Equal("Baseline", health.ScoringMode);
        Assert.StartsWith("InsufficientData", health.LastTrainingOutcome, StringComparison.Ordinal);
        Assert.Equal(Now.AddHours(24), health.NextRetrainOn);
        Assert.Empty(_store.Models);
    }

    [Fact]
    public async Task Generatorverkehr_verdraengt_das_Trainingsfenster_nicht()
    {
        // 21 Werktage Normalbetrieb (ca. 2 000+ Ereignisse je Woche), dazu eine große, jüngere Generatorserie, die bei
        // MaxTrainingEvents sonst alle normalen Ereignisse aus dem Fenster drängt
        for (var d = 1; d <= 21; d++)
            _store.Add(Workday(Now.UtcDateTime.Date.AddDays(-d), subjects: 10, seed: d));
        var normalCount = _store.Events.Count;
        _store.Add(Enumerable.Range(0, 30_000).Select(i => new AuditActivity(
            8_000_000 + i, 99, 1, i % 3 == 0 ? "Delete" : "Update", $@"C:\Shares\x\_lasttest\run\b{i}", Now.UtcDateTime.AddHours(-3).AddMilliseconds(i * 100))));
        var settings = Settings();
        settings.MaxTrainingEvents = normalCount + 1000;
        settings.ExcludedPathSegments = ["_lasttest"];
        var coordinator = Coordinator(settings);

        await coordinator.InitializeAsync(CancellationToken.None);
        await coordinator.RunCycleAsync(CancellationToken.None);

        var model = Assert.Single(_store.Models);
        Assert.Equal(normalCount, model.TrainingEventCount);
    }

    [Fact]
    public async Task Training_speichert_versioniertes_Modell_und_bewertet_damit_neue_Ereignisse()
    {
        for (var d = 1; d <= 21; d++)
            _store.Add(Workday(Now.UtcDateTime.Date.AddDays(-d), subjects: 10, seed: d));
        var coordinator = Coordinator(Settings());

        await coordinator.InitializeAsync(CancellationToken.None);
        await coordinator.RunCycleAsync(CancellationToken.None);

        var model = Assert.Single(_store.Models);
        Assert.Equal(MlScoringCoordinator.AnomalyModelName, model.ModelName);
        Assert.True(File.Exists(model.ModelFilePath));
        Assert.StartsWith(_dir, model.ModelFilePath, StringComparison.Ordinal);
        Assert.InRange(model.Accuracy, 0.9, 1.0);
        var health = _state.Snapshot();
        Assert.Equal("Model", health.ScoringMode);
        Assert.StartsWith("kmeans-v1-20261202T1200Z", health.ActiveModelVersion, StringComparison.Ordinal);
        Assert.Equal(new DateTimeOffset(2026, 12, 6, 3, 0, 0, TimeSpan.Zero), health.NextRetrainOn);

        // Massenlöschung kurz nach dem Training
        _store.Add(Enumerable.Range(0, 120).Select(i => new AuditActivity(
            9_000_000 + i, 3, 1, "Delete", $@"\\fs01\p\d{i}.dwg", Now.UtcDateTime.AddMinutes(-20).AddSeconds(i * 2))));
        await coordinator.RunCycleAsync(CancellationToken.None);

        var burst = _store.Scores.Values.Where(s => s.EventId >= 9_000_000).ToList();
        Assert.Equal(120, burst.Count);
        Assert.All(burst, s => Assert.Equal(health.ActiveModelVersion, s.ModelVersion));
        Assert.All(burst.Where(s => s.EventId >= 9_000_060), s => Assert.True(s.IsSuspicious));
    }

    [Fact]
    public async Task Bewertung_ist_idempotent()
    {
        _store.Add(Workday(Now.UtcDateTime.Date.AddDays(-1), subjects: 3, seed: 2));
        var coordinator = Coordinator(Settings(minTraining: 100_000));
        await coordinator.InitializeAsync(CancellationToken.None);

        await coordinator.RunCycleAsync(CancellationToken.None);
        var first = _store.Scores.Count;
        await coordinator.RunCycleAsync(CancellationToken.None);

        Assert.Equal(first, _store.Scores.Count);
        Assert.Equal(0, _store.DuplicateInserts);
    }

    [Fact]
    public async Task Neustart_laedt_das_aktive_Modell_ohne_neues_Training()
    {
        for (var d = 1; d <= 21; d++)
            _store.Add(Workday(Now.UtcDateTime.Date.AddDays(-d), subjects: 10, seed: d));
        var first = Coordinator(Settings());
        await first.InitializeAsync(CancellationToken.None);
        await first.RunCycleAsync(CancellationToken.None);
        var version = _state.Snapshot().ActiveModelVersion;

        var restarted = new MlRuntimeState();
        var second = Coordinator(Settings(), restarted);
        await second.InitializeAsync(CancellationToken.None);
        await second.RunCycleAsync(CancellationToken.None);

        Assert.Single(_store.Models);
        Assert.Equal(version, restarted.Snapshot().ActiveModelVersion);
        Assert.Equal("Model", restarted.Snapshot().ScoringMode);
    }

    [Fact]
    public async Task Fehlende_Modelldatei_faellt_auf_Basislinie_zurueck_und_trainiert_neu()
    {
        for (var d = 1; d <= 21; d++)
            _store.Add(Workday(Now.UtcDateTime.Date.AddDays(-d), subjects: 10, seed: d));
        _store.Models.Add(new ActiveModelRecord(1, MlScoringCoordinator.AnomalyModelName, Now.UtcDateTime.AddDays(-3), 5000, 0.99, Path.Combine(_dir, "weg", "model.zip"), new string('a', 64), new string('b', 64)));
        var coordinator = Coordinator(Settings());

        await coordinator.InitializeAsync(CancellationToken.None);
        Assert.Equal("Baseline", _state.Snapshot().ScoringMode);
        await coordinator.RunCycleAsync(CancellationToken.None);

        Assert.Equal(2, _store.Models.Count);
        Assert.Equal("Model", _state.Snapshot().ScoringMode);
    }

    [Fact]
    public async Task Angefordertes_Neutraining_laeuft_im_naechsten_Zyklus()
    {
        for (var d = 1; d <= 21; d++)
            _store.Add(Workday(Now.UtcDateTime.Date.AddDays(-d), subjects: 10, seed: d));
        var coordinator = Coordinator(Settings());
        await coordinator.InitializeAsync(CancellationToken.None);
        await coordinator.RunCycleAsync(CancellationToken.None);

        _time.Advance(TimeSpan.FromHours(1));
        Assert.True(_state.RequestRetrain());
        await coordinator.RunCycleAsync(CancellationToken.None);

        Assert.Equal(2, _store.Models.Count);
        Assert.Equal("Manual: Trained", _state.Snapshot().LastTrainingOutcome);
        Assert.False(_state.Snapshot().RetrainPending);
    }

    [Fact]
    public void Modellverzeichnis_relativ_zum_Inhaltsverzeichnis_und_Standard()
    {
        var root = Path.Combine(Path.GetTempPath(), "app");

        Assert.Equal(Path.Combine(root, "daten", "ml"), new MlModelLocation(Path.Combine("daten", "ml"), root).Directory);
        Assert.Equal("/abs/ml", new MlModelLocation("/abs/ml", root).Directory);
        Assert.EndsWith(Path.Combine("ml-models"), new MlModelLocation("", root).Directory, StringComparison.Ordinal);
    }

    /// <summary>Ein Werktag normaler Aktivität (08:00–17:00 UTC), deterministisch.</summary>
    internal static IEnumerable<AuditActivity> Workday(DateTime dateUtc, int subjects, int seed)
    {
        if (dateUtc.DayOfWeek is DayOfWeek.Saturday or DayOfWeek.Sunday)
            yield break;
        var rng = new Random(seed);
        for (var s = 1; s <= subjects; s++)
        {
            var count = rng.Next(15, 30);
            for (var i = 0; i < count; i++)
            {
                var action = rng.Next(10) switch { < 6 => "Update", < 9 => "Create", _ => "Delete" };
                yield return new AuditActivity(
                    seed * 100_000L + s * 1000L + i, s, s % 2 + 1, action, $@"\\fs01\projekte\p{s}\plan{rng.Next(200)}.dwg",
                    DateTime.SpecifyKind(dateUtc, DateTimeKind.Utc).AddHours(8).AddSeconds(rng.Next(9 * 3600)));
            }
        }
    }

    internal sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;

        public void Advance(TimeSpan by) => _now += by;

        public override DateTimeOffset GetUtcNow() => _now;
    }

    /// <summary>Wächter-Fake: protokolliert geschützte Verzeichnisse oder verweigert wie bei einer zu offenen ACL.</summary>
    internal sealed class RecordingGuard : ISecretDirectoryGuard
    {
        public List<string> Secured { get; } = [];

        public bool Refuse { get; set; }

        public void EnsureSecure(string directory)
        {
            if (Refuse)
                throw new InvalidOperationException("Verzeichnis ist nicht ausreichend geschützt.");
            Directory.CreateDirectory(directory);
            Secured.Add(directory);
        }
    }

    /// <summary>Speicher-Fake mit den Semantiken der SQL-Implementierung.</summary>
    internal sealed class FakeMlStore : IMlScoringStore
    {
        public List<AuditActivity> Events { get; } = [];

        public Dictionary<long, ActivityScore> Scores { get; } = [];

        public List<ActiveModelRecord> Models { get; } = [];

        public int DuplicateInserts { get; private set; }

        public void Add(IEnumerable<AuditActivity> events) => Events.AddRange(events);

        public Task<IReadOnlyList<AuditActivity>> GetUnscoredAsync(DateTime notBefore, DateTime ingestedBefore, int max, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<AuditActivity>>([.. Events.Where(e => e.Timestamp >= notBefore && !Scores.ContainsKey(e.EventId))
                .OrderBy(e => e.Timestamp).ThenBy(e => e.EventId).Take(max)]);

        public Task<long> CountUnscoredAsync(DateTime notBefore, CancellationToken ct) =>
            Task.FromResult((long)Events.Count(e => e.Timestamp >= notBefore && !Scores.ContainsKey(e.EventId)));

        public Task<IReadOnlyList<AuditActivity>> GetSubjectContextAsync(IReadOnlyCollection<long> subjectIds, DateTime from, DateTime to, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<AuditActivity>>([.. Events.Where(e => subjectIds.Contains(e.SubjectId) && e.Timestamp > from && e.Timestamp <= to)]);

        /// <summary>Wie die SQL-Implementierung: Ausnahmen wirken vor der Obergrenze der jüngsten Ereignisse.</summary>
        public Task<IReadOnlyList<AuditActivity>> GetTrainingHistoryAsync(DateTime from, int max, IReadOnlyCollection<string> excludedPathSegments, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<AuditActivity>>([.. Events
                .Where(e => e.Timestamp >= from && !e.FilePath.Split('\\').SkipLast(1).Any(seg => excludedPathSegments.Contains(seg, StringComparer.OrdinalIgnoreCase)))
                .OrderByDescending(e => e.Timestamp).Take(max)]);

        public Task<int> InsertScoresAsync(IReadOnlyList<ActivityScore> scores, DateTime scoredOn, CancellationToken ct)
        {
            var added = 0;
            foreach (var s in scores)
            {
                if (Scores.TryAdd(s.EventId, s))
                    added++;
                else
                    DuplicateInserts++;
            }

            return Task.FromResult(added);
        }

        public Task<ActiveModelRecord?> GetActiveModelAsync(string modelName, CancellationToken ct) =>
            Task.FromResult(Models.LastOrDefault(m => m.ModelName == modelName));

        public Task RecordModelAsync(string modelName, DateTime trainedOn, int trainingEventCount, double accuracy, string modelFilePath,
            string modelSha256, string metaSha256, CancellationToken ct)
        {
            Models.Add(new ActiveModelRecord(Models.Count + 1, modelName, trainedOn, trainingEventCount, accuracy, modelFilePath, modelSha256, metaSha256));
            return Task.CompletedTask;
        }
    }
}
