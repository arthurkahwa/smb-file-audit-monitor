using SmbFileAuditMonitor.Shared.Auditing;

namespace SmbFileAuditMonitor.Shared.Tests.Auditing;

/// <summary>Auswertung der <c>auditpol /get /r</c>-Ausgabe; unbekannte Ausgaben müssen geschlossen scheitern (Spec 3b.5).</summary>
public class AuditPolicyParserTests
{
    private const string Header =
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting";

    private const string FileSystemGuid = "{0CCE921D-69AE-11D9-BED3-505054503030}";
    private const string FileShareGuid = "{0CCE9224-69AE-11D9-BED3-505054503030}";

    private static string Csv(string guid, string setting, string name = "File System") =>
        $"{Header}\r\nTESTHOST,System,{name},{guid},{setting},\r\n";

    [Theory]
    [InlineData("Success", true, false)]
    [InlineData("Success and Failure", true, true)]
    [InlineData("Failure", false, true)]
    [InlineData("No Auditing", false, false)]
    [InlineData("success and failure", true, true)]
    [InlineData("  Success  ", true, false)]
    [InlineData("Erfolg", true, false)]
    [InlineData("Erfolg und Fehler", true, true)]
    [InlineData("Fehler", false, true)]
    public void BekannteEinstellung_wirdErkannt(string text, bool success, bool failure)
    {
        var result = AuditPolicyParser.Parse(Csv(FileSystemGuid, text), AuditSubcategory.FileSystem);

        Assert.Null(result.Error);
        Assert.Equal(new AuditPolicySetting(success, failure), result.Setting);
    }

    [Fact]
    public void FileShare_wirdUeberGuidGefunden()
    {
        var result = AuditPolicyParser.Parse(Csv(FileShareGuid, "Success", "File Share"), AuditSubcategory.FileShare);

        Assert.True(result.SuccessAudited);
    }

    [Fact]
    public void AnderesGuid_ergibtFehler_ausgeschlossenFalschePolitik()
    {
        var result = AuditPolicyParser.Parse(Csv(FileShareGuid, "Success"), AuditSubcategory.FileSystem);

        Assert.Null(result.Setting);
        Assert.False(result.SuccessAudited);
        Assert.NotNull(result.Error);
    }

    [Theory]
    [InlineData("Operation réussie")]
    [InlineData("Éxito")]
    [InlineData("")]
    [InlineData("\"Success, Failure\"")]
    [InlineData("Enabled")]
    public void UnbekannteOderLokalisierteEinstellung_scheitertGeschlossen(string text)
    {
        var result = AuditPolicyParser.Parse(Csv(FileSystemGuid, text), AuditSubcategory.FileSystem);

        Assert.Null(result.Setting);
        Assert.False(result.SuccessAudited);
        Assert.NotNull(result.Error);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   \r\n  ")]
    [InlineData("Fehler: Zugriff verweigert")]
    [InlineData("Machine Name,Policy Target\r\nX,Y")]
    public void LeereOderUnbrauchbareAusgabe_scheitertGeschlossen(string? output)
    {
        var result = AuditPolicyParser.Parse(output, AuditSubcategory.FileSystem);

        Assert.Null(result.Setting);
        Assert.NotNull(result.Error);
    }

    [Fact]
    public void WiderspruechlicheDoppelzeilen_scheitern()
    {
        var csv = Csv(FileSystemGuid, "Success") + $"TESTHOST,System,File System,{FileSystemGuid},No Auditing,\r\n";

        var result = AuditPolicyParser.Parse(csv, AuditSubcategory.FileSystem);

        Assert.Null(result.Setting);
        Assert.NotNull(result.Error);
    }

    [Fact]
    public void GleicheDoppelzeilen_sindZulaessig()
    {
        var csv = Csv(FileSystemGuid, "Success") + $"TESTHOST,System,File System,{FileSystemGuid},Success,\r\n";

        Assert.True(AuditPolicyParser.Parse(csv, AuditSubcategory.FileSystem).SuccessAudited);
    }

    [Fact]
    public void GefuehrteFelder_mitKommaImNamen_werdenKorrektGetrennt()
    {
        var csv = $"{Header}\n\"TEST,HOST\",System,\"File, System\",{FileSystemGuid},\"Success and Failure\",\n";

        Assert.Equal(new AuditPolicySetting(true, true), AuditPolicyParser.Parse(csv, AuditSubcategory.FileSystem).Setting);
    }

    [Fact]
    public void UeberlangeAusgabe_wirdAbgewiesen()
    {
        var csv = Csv(FileSystemGuid, "Success") + new string('x', AuditPolicyParser.MaxOutputLength);

        var result = AuditPolicyParser.Parse(csv, AuditSubcategory.FileSystem);

        Assert.Null(result.Setting);
        Assert.NotNull(result.Error);
    }

    [Fact]
    public void Fehlermeldung_enthaeltNieDenRohtext()
    {
        var result = AuditPolicyParser.Parse(Csv(FileSystemGuid, "GEHEIMER-TEXT"), AuditSubcategory.FileSystem);

        Assert.DoesNotContain("GEHEIMER", result.Error, StringComparison.Ordinal);
    }

    [Fact]
    public void Unterkategorie_Guids_sindFest()
    {
        Assert.Equal(Guid.Parse(FileSystemGuid), AuditSubcategories.GuidOf(AuditSubcategory.FileSystem));
        Assert.Equal(Guid.Parse(FileShareGuid), AuditSubcategories.GuidOf(AuditSubcategory.FileShare));
        Assert.Throws<ArgumentOutOfRangeException>(() => AuditSubcategories.GuidOf((AuditSubcategory)99));
    }

    [Fact]
    public void AuditpolArgumente_sindFestUndEnthaltenNurDieGuid()
    {
        Assert.Equal(
            new[] { "/get", $"/subcategory:{FileSystemGuid}", "/r" },
            AuditpolArguments.For(AuditSubcategory.FileSystem));
        Assert.Equal(
            new[] { "/get", $"/subcategory:{FileShareGuid}", "/r" },
            AuditpolArguments.For(AuditSubcategory.FileShare));
    }
}
