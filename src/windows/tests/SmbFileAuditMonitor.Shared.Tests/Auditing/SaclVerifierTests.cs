using SmbFileAuditMonitor.Shared.Auditing;
using SmbFileAuditMonitor.Shared.Watcher;

namespace SmbFileAuditMonitor.Shared.Tests.Auditing;

/// <summary>SACL-/Audit-Policy-Prüfung einer Freigabe (Spec 3b.5): jede Unsicherheit gilt als „nicht konfiguriert“.</summary>
public class SaclVerifierTests
{
    private const string Everyone = "S-1-1-0";
    private const string AuthenticatedUsers = "S-1-5-11";
    private const string ForeignSid = "S-1-5-21-1111-2222-3333-1001";

    // Schreiben, Löschen, Rechte- und Besitzänderung (GPO_AUDIT_CONFIGURATION 2.2)
    private const uint Required = SaclRequirements.WriteAndDeleteMask;
    private const uint ReadData = 0x1;

    private static SaclAuditRule Rule(
        string sid = Everyone, uint mask = Required, bool success = true, bool failure = false,
        bool inheritOnly = false, bool container = true, bool objects = true, bool noPropagate = false) =>
        new(sid, mask, success, failure, inheritOnly, container, objects, noPropagate);

    // #57: ListDirectory nur auf Ordnern (ContainerInherit), belegt den Benutzer einer Ordner-Anlage
    private static SaclAuditRule FolderList(uint mask = ReadData, bool objects = false, bool noPropagate = false) =>
        Rule(mask: mask, objects: objects, noPropagate: noPropagate);

    private sealed class FakePolicy : IAuditPolicyReader
    {
        public Dictionary<AuditSubcategory, AuditPolicyReading> Readings { get; } = new()
        {
            [AuditSubcategory.FileSystem] = AuditPolicyReading.Ok(new AuditPolicySetting(true, false)),
            [AuditSubcategory.FileShare] = AuditPolicyReading.Ok(new AuditPolicySetting(true, false)),
        };

        public Exception? Throw { get; set; }
        public List<AuditSubcategory> Calls { get; } = [];

        public Task<AuditPolicyReading> ReadAsync(AuditSubcategory subcategory, CancellationToken ct)
        {
            Calls.Add(subcategory);
            return Throw is null ? Task.FromResult(Readings[subcategory]) : Task.FromException<AuditPolicyReading>(Throw);
        }
    }

    private sealed class FakeSacl : ISaclReader
    {
        public SaclReadResult Result { get; set; } = SaclReadResult.Ok([Rule(), FolderList()]);
        public Exception? Throw { get; set; }
        public List<string> Paths { get; } = [];

        public Task<SaclReadResult> ReadAsync(string localPath, CancellationToken ct)
        {
            Paths.Add(localPath);
            return Throw is null ? Task.FromResult(Result) : Task.FromException<SaclReadResult>(Throw);
        }
    }

    private readonly FakePolicy _policy = new();
    private readonly FakeSacl _sacl = new();

    private SaclVerifier Sut(bool checkFileShare = false) =>
        new(_policy, _sacl, new SaclVerifierOptions(checkFileShare));

    private static MonitoredShareConfig Share(string? local = @"D:\Shares\Finance", bool readAuditing = false) =>
        new(5, @"\\FS01\Finance", local, "Finance", true, local is null, null, true, null, null, readAuditing);

    [Fact]
    public async Task AllesKonfiguriert_istGesund_FileSharePolicyBleibtNull()
    {
        var result = await Sut().VerifyAsync(Share(), CancellationToken.None);

        Assert.True(result.IsHealthy);
        Assert.Equal(5, result.ShareId);
        Assert.True(result.AuditPolicyOk);
        Assert.True(result.SaclPresent);
        Assert.True(result.Reachable);
        Assert.Null(result.FileShareAuditPolicyOk);
        Assert.Equal([AuditSubcategory.FileSystem], _policy.Calls);
        Assert.Equal([@"D:\Shares\Finance"], _sacl.Paths);
    }

    [Fact]
    public async Task OhneAuflistenAufOrdnern_istSaclNichtVollstaendig()
    {
        _sacl.Result = SaclReadResult.Ok([Rule()]);

        var result = await Sut().VerifyAsync(Share(), CancellationToken.None);

        Assert.False(result.SaclPresent);
        Assert.Contains("ListDirectory", result.Detail, StringComparison.Ordinal);
    }

    public static TheoryData<string, SaclAuditRule, bool> AuflistenVarianten => new()
    {
        { "nur Ordner (ContainerInherit)", FolderList(), true },
        { "Ordner und Dateien (Lese-Überwachung)", FolderList(objects: true), true },
        { "nur direkte Unterordner", FolderList(noPropagate: true), false },
        { "nur Dateien", Rule(mask: ReadData, container: false), false },
    };

    [Theory]
    [MemberData(nameof(AuflistenVarianten))]
    public async Task AuflistenAufOrdnern_mussAnAlleUnterordnerVererbtWerden(string szenario, SaclAuditRule list, bool erwartet)
    {
        _sacl.Result = SaclReadResult.Ok([Rule(), list]);

        var result = await Sut().VerifyAsync(Share(), CancellationToken.None);

        Assert.Equal(erwartet, result.SaclPresent);
        Assert.False(string.IsNullOrEmpty(szenario));
    }

    [Fact]
    public async Task NichtMarkierterServer_mitDeaktivierterFileSharePolicy_bleibtNullNieFalse()
    {
        _policy.Readings[AuditSubcategory.FileShare] = AuditPolicyReading.Ok(new AuditPolicySetting(false, false));

        var result = await Sut(checkFileShare: false).VerifyAsync(Share(), CancellationToken.None);

        Assert.Null(result.FileShareAuditPolicyOk);
        Assert.True(result.IsHealthy);
    }

    [Fact]
    public async Task MarkierterServer_mitAktiverFileSharePolicy_istTrueUndGesund()
    {
        var result = await Sut(checkFileShare: true).VerifyAsync(Share(), CancellationToken.None);

        Assert.True(result.FileShareAuditPolicyOk);
        Assert.True(result.IsHealthy);
    }

    [Fact]
    public async Task MarkierterServer_mitInaktiverFileSharePolicy_istFalseUndUngesund()
    {
        _policy.Readings[AuditSubcategory.FileShare] = AuditPolicyReading.Ok(new AuditPolicySetting(false, true));

        var result = await Sut(checkFileShare: true).VerifyAsync(Share(), CancellationToken.None);

        Assert.False(result.FileShareAuditPolicyOk);
        Assert.False(result.IsHealthy);
        Assert.True(result.AuditPolicyOk);
        Assert.True(result.SaclPresent);
        Assert.Contains("File Share", result.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task MarkierterServer_FileSharePolicyNichtLesbar_istFalse()
    {
        _policy.Readings[AuditSubcategory.FileShare] = AuditPolicyReading.Failed("kaputt");

        var result = await Sut(checkFileShare: true).VerifyAsync(Share(), CancellationToken.None);

        Assert.False(result.FileShareAuditPolicyOk);
        Assert.False(result.IsHealthy);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public async Task FileSystemPolicy_nurMitErfolgAktiv(bool success, bool failure)
    {
        _policy.Readings[AuditSubcategory.FileSystem] = AuditPolicyReading.Ok(new AuditPolicySetting(success, failure));

        var result = await Sut().VerifyAsync(Share(), CancellationToken.None);

        Assert.Equal(success, result.AuditPolicyOk);
        Assert.Equal(success, result.IsHealthy);
    }

    [Fact]
    public async Task FileSystemPolicyNichtLesbar_istNichtOk()
    {
        _policy.Readings[AuditSubcategory.FileSystem] = AuditPolicyReading.Failed("nicht auswertbar");

        var result = await Sut().VerifyAsync(Share(), CancellationToken.None);

        Assert.False(result.AuditPolicyOk);
        Assert.False(result.IsHealthy);
        Assert.Contains("File System", result.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AusnahmeBeimPolicyLesen_scheitertGeschlossen_ohneAusnahmetext()
    {
        _policy.Throw = new InvalidOperationException("GEHEIM");

        var result = await Sut().VerifyAsync(Share(), CancellationToken.None);

        Assert.False(result.AuditPolicyOk);
        Assert.False(result.IsHealthy);
        Assert.DoesNotContain("GEHEIM", result.Detail, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(Everyone)]
    [InlineData(AuthenticatedUsers)]
    [InlineData("s-1-1-0")]
    public async Task ErfolgsRegel_fuerJederOderAuthentifizierte_genuegt(string sid)
    {
        _sacl.Result = SaclReadResult.Ok([Rule(sid), FolderList()]);

        Assert.True((await Sut().VerifyAsync(Share(), CancellationToken.None)).SaclPresent);
    }

    [Fact]
    public async Task KeineRegeln_keinSacl()
    {
        _sacl.Result = SaclReadResult.Ok([]);

        var result = await Sut().VerifyAsync(Share(), CancellationToken.None);

        Assert.False(result.SaclPresent);
        Assert.True(result.Reachable);
        Assert.False(result.IsHealthy);
    }

    [Theory]
    [MemberData(nameof(UngenuegendeRegeln))]
    public async Task UngenuegendeRegel_keinSacl(SaclAuditRule rule)
    {
        _sacl.Result = SaclReadResult.Ok([rule]);

        var result = await Sut().VerifyAsync(Share(), CancellationToken.None);

        Assert.False(result.SaclPresent);
        Assert.False(result.IsHealthy);
    }

    public static TheoryData<SaclAuditRule> UngenuegendeRegeln() => new()
    {
        Rule(sid: ForeignSid),                       // anderer Prinzipal
        Rule(success: false, failure: true),         // nur Fehlversuche
        Rule(inheritOnly: true),                     // gilt nicht für den Ordner selbst
        Rule(container: false),                      // nicht an Unterordner vererbt
        Rule(objects: false),                        // nicht an Dateien vererbt
        Rule(noPropagate: true),                     // nur eine Ebene
        Rule(mask: Required & ~0x10000u),            // Löschen fehlt
        Rule(mask: Required & ~0x80000u),            // Besitzübernahme fehlt
        Rule(mask: 0),                               // leer
    };

    [Fact]
    public async Task RechteAufMehrereRegelnVerteilt_werdenVereinigt()
    {
        _sacl.Result = SaclReadResult.Ok([Rule(mask: 0x10000 | 0x2), Rule(sid: AuthenticatedUsers, mask: Required), FolderList()]);

        Assert.True((await Sut().VerifyAsync(Share(), CancellationToken.None)).SaclPresent);
    }

    [Fact]
    public async Task OrdnerRegelUndNurVererbteRegel_ergaenzenSich()
    {
        // Ein Eintrag „nur dieser Ordner“, einer „nur Unterordner und Dateien“: zusammen vollständig
        _sacl.Result = SaclReadResult.Ok(
        [
            Rule(container: false, objects: false),
            Rule(inheritOnly: true),
            FolderList(),
        ]);

        Assert.True((await Sut().VerifyAsync(Share(), CancellationToken.None)).SaclPresent);
    }

    [Fact]
    public async Task NurFuerOrdnerOhneVererbung_genuegtNicht()
    {
        _sacl.Result = SaclReadResult.Ok([Rule(container: false, objects: false)]);

        Assert.False((await Sut().VerifyAsync(Share(), CancellationToken.None)).SaclPresent);
    }

    [Fact]
    public async Task GenericAll_giltAlsVollstaendig()
    {
        _sacl.Result = SaclReadResult.Ok([Rule(mask: 0x10000000)]);

        Assert.True((await Sut().VerifyAsync(Share(), CancellationToken.None)).SaclPresent);
    }

    [Fact]
    public async Task FremdeRegelenNebenGueltiger_stoeren_nicht()
    {
        _sacl.Result = SaclReadResult.Ok([Rule(sid: ForeignSid, mask: 1), Rule(), FolderList()]);

        Assert.True((await Sut().VerifyAsync(Share(), CancellationToken.None)).SaclPresent);
    }

    [Fact]
    public async Task Leseauditing_verlangtZusaetzlichReadData()
    {
        _sacl.Result = SaclReadResult.Ok([Rule()]);
        Assert.False((await Sut().VerifyAsync(Share(readAuditing: true), CancellationToken.None)).SaclPresent);

        _sacl.Result = SaclReadResult.Ok([Rule(mask: Required | ReadData)]);
        Assert.True((await Sut().VerifyAsync(Share(readAuditing: true), CancellationToken.None)).SaclPresent);
    }

    [Fact]
    public async Task OrdnerNichtGefunden_nichtErreichbar_keinSacl()
    {
        _sacl.Result = SaclReadResult.Unreachable();

        var result = await Sut().VerifyAsync(Share(), CancellationToken.None);

        Assert.False(result.Reachable);
        Assert.False(result.SaclPresent);
        Assert.False(result.IsHealthy);
    }

    [Fact]
    public async Task SaclNichtLesbar_ZugriffVerweigert_ErreichbarAberKeinSacl()
    {
        _sacl.Result = SaclReadResult.Failed("Privileg SeSecurityPrivilege fehlt.");

        var result = await Sut().VerifyAsync(Share(), CancellationToken.None);

        Assert.True(result.Reachable);
        Assert.False(result.SaclPresent);
        Assert.Contains("SeSecurityPrivilege", result.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AusnahmeBeimSaclLesen_scheitertGeschlossen()
    {
        _sacl.Throw = new UnauthorizedAccessException("GEHEIM");

        var result = await Sut().VerifyAsync(Share(), CancellationToken.None);

        Assert.False(result.SaclPresent);
        Assert.False(result.IsHealthy);
        Assert.DoesNotContain("GEHEIM", result.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task NichtAufgeloesteFreigabe_nichtErreichbar_ohneLeseversuch()
    {
        var result = await Sut().VerifyAsync(Share(local: null), CancellationToken.None);

        Assert.False(result.Reachable);
        Assert.False(result.IsHealthy);
        Assert.Empty(_sacl.Paths);
    }

    [Fact]
    public async Task ZuvieleRegeln_werdenAbgewiesen()
    {
        _sacl.Result = SaclReadResult.Ok(Enumerable.Repeat(Rule(sid: ForeignSid), SaclVerifier.MaxRules + 1).ToList());

        var result = await Sut().VerifyAsync(Share(), CancellationToken.None);

        Assert.False(result.SaclPresent);
        Assert.False(result.IsHealthy);
    }

    [Fact]
    public async Task Detail_enthaeltKeineSid_undIstBegrenzt()
    {
        _sacl.Result = SaclReadResult.Ok([Rule(sid: ForeignSid)]);
        _policy.Readings[AuditSubcategory.FileSystem] = AuditPolicyReading.Failed(new string('x', 5000));

        var result = await Sut().VerifyAsync(Share(), CancellationToken.None);

        Assert.DoesNotContain("S-1-5-21", result.Detail, StringComparison.Ordinal);
        Assert.True(result.Detail.Length <= SaclCheckResult.MaxDetailLength);
    }

    [Fact]
    public async Task Abbruch_wirdWeitergereicht()
    {
        _sacl.Throw = new OperationCanceledException();

        await Assert.ThrowsAsync<OperationCanceledException>(() => Sut().VerifyAsync(Share(), CancellationToken.None));
    }

    [Fact]
    public async Task GesundesErgebnis_hatLeereKurzeBeschreibung()
    {
        var result = await Sut().VerifyAsync(Share(), CancellationToken.None);

        Assert.False(string.IsNullOrWhiteSpace(result.Detail));
        Assert.Contains("in Ordnung", result.Detail, StringComparison.Ordinal);
    }
}
