using System.Runtime.CompilerServices;
using System.Text;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Reconciliation;
using SmbFileAuditMonitor.Shared.Secrets;
using SmbFileAuditMonitor.Shared.Watcher.Hosting;

namespace SmbFileAuditMonitor.Shared.Tests.Watcher;

/// <summary>Bausteine des Dienst-Hosts (#42): InstanceId-Datei, Verbindungszeichenfolge, Nachspiel-Aufzeichnung.</summary>
public sealed class HostingBuildingBlockTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "fw-host-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir))
            Directory.Delete(_dir, recursive: true);
    }

    // ------------------------------------------------------------------ InstanceId

    [Fact]
    public void InstanceId_WirdBeimErstenStartErzeugt_UndDanachGelesen()
    {
        var path = Path.Combine(_dir, "instance.id");
        var first = InstanceIdFile.LoadOrCreate(path, () => Guid.Parse("11111111-1111-1111-1111-111111111111"));
        var second = InstanceIdFile.LoadOrCreate(path, () => throw new InvalidOperationException("nicht neu erzeugen"));

        Assert.Equal(Guid.Parse("11111111-1111-1111-1111-111111111111"), first);
        Assert.Equal(first, second);
    }

    [Theory]
    [InlineData("kaputt")]
    [InlineData("00000000-0000-0000-0000-000000000000")]
    public void InstanceId_UngueltigeDatei_WirftStattNeuZuErzeugen(string content)
    {
        Directory.CreateDirectory(_dir);
        var path = Path.Combine(_dir, "instance.id");
        File.WriteAllText(path, content);

        Assert.Throws<InvalidDataException>(() => InstanceIdFile.LoadOrCreate(path, Guid.NewGuid));
        Assert.Equal(content, File.ReadAllText(path));
    }

    // ------------------------------------------------------------------ Verbindungszeichenfolge

    [Fact]
    public void Verbindung_OhnePasswortgeheimnis_BleibtUnveraendert()
    {
        var cs = WatcherConnectionString.Build("Server=sql;Database=FileAuditDb;Integrated Security=true", new MemorySecrets());

        Assert.Contains("Integrated Security=True", cs, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Password", cs, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Verbindung_PasswortKommtAusDemSecretStore()
    {
        var secrets = new MemorySecrets();
        secrets.Set(WatcherConnectionString.PasswordSecretName, Encoding.UTF8.GetBytes("geheim;1"));

        var cs = WatcherConnectionString.Build("Server=sql;Database=FileAuditDb;User ID=sfam_dev", secrets);

        var builder = new Microsoft.Data.SqlClient.SqlConnectionStringBuilder(cs);
        Assert.Equal("geheim;1", builder.Password);
        Assert.Equal("sfam_dev", builder.UserID);
    }

    [Theory]
    [InlineData("Server=sql;Password=x")]
    [InlineData("Server=sql;pwd=x")]
    [InlineData("")]
    public void Verbindung_PasswortInKonfigurationOderLeer_Wirft(string configured) =>
        Assert.Throws<InvalidOperationException>(() => WatcherConnectionString.Build(configured, new MemorySecrets()));

    // ------------------------------------------------------------------ Nachspiel-Aufzeichnung

    [Fact]
    public async Task Nachspiel_MerktDateiereignisseUeberwachterFreigabenUndLoeschungenOhnePfad()
    {
        var inner = new StaticBackfill(
            Parsed(1, @"\\?\D:\Shares\Finance\a.txt"),
            Parsed(2, @"C:\Windows\x.dll"),
            Parsed(3, ""));
        var sut = new RecordingBackfillSource(inner, path => path.Contains(@"\Shares\Finance\", StringComparison.OrdinalIgnoreCase));

        var seen = new List<long>();
        await foreach (var p in sut.ReadBackwardsAsync(0, 10, CancellationToken.None))
            seen.Add(p.RecordId);

        Assert.Equal([1L, 2L, 3L], seen);
        Assert.Equal(new HashSet<long> { 1, 3 }, sut.InScopeRecords());
        Assert.Equal(new HashSet<long> { 2 }, sut.OutOfScopeRecords());
        Assert.Equal(new SecurityLogExtent(1, 3), await sut.GetExtentAsync(CancellationToken.None));
    }

    private static FileAccessParsed Parsed(long id, string path) =>
        new(new SecurityAuditEvent(4663, path, 0x2, new SubjectIdentity("S-1", "x"), T0, id), id, "0x1", "File", null);

    private sealed class StaticBackfill(params FileAccessParsed[] items) : ISecurityLogBackfillSource
    {
        public Task<SecurityLogExtent?> GetExtentAsync(CancellationToken ct) =>
            Task.FromResult<SecurityLogExtent?>(new SecurityLogExtent(1, 3));

        public async IAsyncEnumerable<FileAccessParsed> ReadBackwardsAsync(long afterRecordId, long upToRecordId,
            [EnumeratorCancellation] CancellationToken ct)
        {
            foreach (var item in items)
            {
                await Task.Yield();
                yield return item;
            }
        }
    }

    private sealed class MemorySecrets : ISecretStore
    {
        private readonly Dictionary<string, byte[]> _values = new(StringComparer.OrdinalIgnoreCase);

        public byte[]? Get(string name) => _values.GetValueOrDefault(name);

        public void Set(string name, byte[] value) => _values[name] = value;

        public bool Remove(string name) => _values.Remove(name);
    }
}
