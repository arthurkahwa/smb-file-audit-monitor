using SmbFileAuditMonitor.Shared.Secrets;

namespace SmbFileAuditMonitor.WatcherService.Tests.Secrets;

/// <summary>
/// ACL-Richtlinie für das Secret-Verzeichnis als reine Daten: nur SYSTEM, Administratoren und das Dienstkonto
/// dürfen Zugriff haben, Besitzer SYSTEM oder Administratoren, Vererbung abgeschaltet.
/// </summary>
public class SecretDirectoryPolicyTests
{
    private const string Service = "S-1-5-80-1234567890-1-2-3-4";
    private const string Users = "S-1-5-32-545";
    private const string Everyone = "S-1-1-0";
    private readonly SecretDirectoryPolicy _policy = new(Service);

    private static SecretDirectoryAcl Acl(string owner = SecretDirectoryPolicy.SystemSid, bool isProtected = true, params SecretAce[] aces) =>
        new(owner, isProtected, aces.Length == 0 ? Expected() : aces);

    private static SecretAce[] Expected() =>
    [
        new(SecretDirectoryPolicy.SystemSid, IsAllow: true, IsInherited: false),
        new(SecretDirectoryPolicy.AdministratorsSid, IsAllow: true, IsInherited: false),
        new(Service, IsAllow: true, IsInherited: false),
    ];

    [Fact]
    public void Erlaubte_Konten_sind_System_Administratoren_und_Dienstkonto()
    {
        Assert.Equal([SecretDirectoryPolicy.SystemSid, SecretDirectoryPolicy.AdministratorsSid, Service], _policy.AllowedSids);
    }

    [Fact]
    public void Dienstkonto_SYSTEM_wird_nicht_doppelt_geführt()
    {
        var policy = new SecretDirectoryPolicy(SecretDirectoryPolicy.SystemSid);

        Assert.Equal([SecretDirectoryPolicy.SystemSid, SecretDirectoryPolicy.AdministratorsSid], policy.AllowedSids);
    }

    [Theory]
    [InlineData("")]
    [InlineData("Administrator")]
    [InlineData(@"LAB\svc-watcher")]
    public void Dienstkonto_muss_eine_SID_sein(string sid)
    {
        Assert.ThrowsAny<ArgumentException>(() => new SecretDirectoryPolicy(sid));
    }

    [Fact]
    public void Korrekte_ACL_ist_gültig()
    {
        Assert.Empty(_policy.Validate(Acl()));
        _policy.ThrowIfInvalid(Acl(), @"C:\ProgramData\x");
    }

    [Fact]
    public void Besitzer_Administratoren_ist_erlaubt()
    {
        Assert.Empty(_policy.Validate(Acl(owner: SecretDirectoryPolicy.AdministratorsSid)));
    }

    [Theory]
    [InlineData(Service)]
    [InlineData(Users)]
    [InlineData(null)]
    public void Fremder_Besitzer_ist_ein_Verstoß(string? owner)
    {
        var violation = Assert.Single(_policy.Validate(Acl(owner: owner!)));
        Assert.Contains("Besitzer", violation, StringComparison.Ordinal);
    }

    [Fact]
    public void Vererbung_muss_abgeschaltet_sein()
    {
        var violation = Assert.Single(_policy.Validate(Acl(isProtected: false)));
        Assert.Contains("Vererbung", violation, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(Users, false)]
    [InlineData(Everyone, false)]
    [InlineData(Users, true)]
    public void Zugriff_weiterer_Konten_ist_ein_Verstoß(string sid, bool inherited)
    {
        var acl = Acl(aces: [.. Expected(), new SecretAce(sid, IsAllow: true, IsInherited: inherited)]);

        var violation = Assert.Single(_policy.Validate(acl));
        Assert.Contains(sid, violation, StringComparison.Ordinal);
    }

    [Fact]
    public void Verweigernde_Einträge_sind_unschädlich()
    {
        var acl = Acl(aces: [.. Expected(), new SecretAce(Everyone, IsAllow: false, IsInherited: false)]);

        Assert.Empty(_policy.Validate(acl));
    }

    [Fact]
    public void Mehrere_Verstöße_werden_alle_gemeldet_und_verweigert()
    {
        var acl = new SecretDirectoryAcl(Users, AccessRulesProtected: false, [.. Expected(), new SecretAce(Everyone, true, true)]);

        Assert.Equal(3, _policy.Validate(acl).Count);
        var ex = Assert.Throws<InvalidOperationException>(() => _policy.ThrowIfInvalid(acl, @"C:\ProgramData\SmbFileAuditMonitor\secrets"));
        Assert.Contains("Secret-Verzeichnis", ex.Message, StringComparison.Ordinal);
        Assert.Contains(@"C:\ProgramData\SmbFileAuditMonitor\secrets", ex.Message, StringComparison.Ordinal);
    }
}
