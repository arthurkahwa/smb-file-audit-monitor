using System.Security.Claims;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Security;
using SmbFileAuditMonitor.WebApp.Tests.Support;

namespace SmbFileAuditMonitor.WebApp.Tests.Auth;

public sealed class UnitTests
{
    private static readonly ResolvedGroups Groups = new(
        new RoleGroup("CN=FileAuditAdmins,OU=Sicherheit,DC=x,DC=y", "S-1-5-21-1-2-3-1001"),
        new RoleGroup("CN=SecurityAuditors,OU=Sicherheit,DC=x,DC=y", "S-1-5-21-1-2-3-1002"));

    [Fact]
    public async Task Rollen_Transformation_vergibt_Rollen_nur_fuer_aufgeloeste_Gruppen_SIDs()
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.GroupSid, "S-1-5-21-1-2-3-1001"), new Claim(ClaimTypes.GroupSid, "S-1-5-21-9-9-9-513")],
            "Test"));
        var sut = new RoleClaimsTransformation(new FixedGroupDirectory(Groups));

        var result = await sut.TransformAsync(principal);

        Assert.True(result.IsInRole(AuthRoles.Admin));
        Assert.False(result.IsInRole(AuthRoles.Auditor));
    }

    [Fact]
    public async Task Rollen_Transformation_ignoriert_gleichnamige_Namens_Claims()
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.Role, @"LAB\FileAuditAdmins"), new Claim(ClaimTypes.GroupSid, "S-1-5-21-6-6-6-1001")], "Test"));
        var sut = new RoleClaimsTransformation(new FixedGroupDirectory(Groups));

        var result = await sut.TransformAsync(principal);

        Assert.False(result.IsInRole(AuthRoles.Admin));
    }

    [Fact]
    public async Task Rollen_Transformation_ist_idempotent_und_fail_closed_ohne_aufgeloeste_Gruppen()
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.GroupSid, "S-1-5-21-1-2-3-1001")], "Test"));
        var sut = new RoleClaimsTransformation(new FixedGroupDirectory(new ResolvedGroups(null, null)));

        var twice = await sut.TransformAsync(await sut.TransformAsync(principal));

        Assert.False(twice.IsInRole(AuthRoles.Admin));
    }

    [Fact]
    public void Gleichnamige_CN_in_anderer_OU_gewaehrt_keine_Rolle()
    {
        var roles = RoleGroupMatcher.RolesFromDns(
            ["CN=FileAuditAdmins,OU=Fremd,DC=x,DC=y", "cn=securityauditors, ou=sicherheit, dc=x, dc=y"], Groups);

        Assert.DoesNotContain(AuthRoles.Admin, roles);
        Assert.Contains(AuthRoles.Auditor, roles);
    }

    [Fact]
    public void Binaere_SID_wird_in_Textform_gewandelt()
    {
        byte[] sid = [1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xE9, 0x03, 0, 0];

        Assert.Equal("S-1-5-21-1-2-3-1001", RoleGroupMatcher.SidToString(sid));
    }

    [Fact]
    public void Aufloesung_ohne_Treffer_gewaehrt_nichts()
    {
        Assert.Empty(RoleGroupMatcher.RolesFromDns(["CN=FileAuditAdmins,OU=Sicherheit,DC=x,DC=y"], new ResolvedGroups(null, null)));
        Assert.Empty(RoleGroupMatcher.RolesFromSids(["S-1-5-21-1-2-3-1001"], new ResolvedGroups(null, null)));
    }

    [Theory]
    [InlineData("anna", "anna", 512, 0, 0L, true)]
    [InlineData("anna", "ANNA", 512, 0, 0L, true)]
    [InlineData("anna", "otto", 512, 0, 0L, false)]
    [InlineData("anna", "anna", 514, 0, 0L, false)]
    [InlineData("anna", "anna", 512, 0x10, 0L, false)]
    [InlineData("anna", "anna", 512, 0, 9223372036854775807L, true)]
    [InlineData("anna", "anna", 512, 0, 1L, false)]
    [InlineData("anna", null, 512, 0, 0L, false)]
    public void Kontopruefung(string submitted, string? sam, int uac, int computed, long expires, bool usable) =>
        Assert.Equal(usable, LdapAccountCheck.IsUsable(submitted, sam, uac, computed, expires, DateTimeOffset.UtcNow));

    [Fact]
    public void Kontopruefung_laesst_zukuenftiges_Ablaufdatum_zu() =>
        Assert.True(LdapAccountCheck.IsUsable("a", "a", 512, 0, DateTimeOffset.UtcNow.AddDays(3).ToFileTime(), DateTimeOffset.UtcNow));

    [Theory]
    [InlineData("anna", true)]
    [InlineData("a.b-c_d", true)]
    [InlineData("anna@lab", false)]
    [InlineData(@"lab\anna", false)]
    [InlineData("", false)]
    public void Benutzername_ohne_At_und_Backslash(string name, bool valid) =>
        Assert.Equal(valid, LdapText.IsValidUserName(name));

    [Theory]
    [InlineData("anna", "anna")]
    [InlineData("a*(b)\\", "a\\2a\\28b\\29\\5c")]
    public void Ldap_Filter_wird_escaped(string input, string expected) =>
        Assert.Equal(expected, LdapText.EscapeFilter(input));

    [Fact]
    public async Task Throttle_reserviert_atomar_unter_Parallelitaet()
    {
        var sut = new LoginThrottle(Options.Create(new AuthOptions { Throttle = { MaxFailures = 3 } }), TimeProvider.System);

        var results = await Task.WhenAll(Enumerable.Range(0, 50).Select(_ => Task.Run(() => sut.TryReserve("anna"))));

        Assert.Equal(3, results.Count(r => r));
    }

    [Fact]
    public void Throttle_Reset_gibt_Konto_frei()
    {
        var sut = new LoginThrottle(Options.Create(new AuthOptions { Throttle = { MaxFailures = 1 } }), TimeProvider.System);
        Assert.True(sut.TryReserve("anna"));
        Assert.False(sut.TryReserve("anna"));

        sut.Reset("anna");

        Assert.True(sut.TryReserve("anna"));
    }

    [Fact]
    public void Token_Schluessel_Pflicht_und_Mindestlaenge()
    {
        var store = new InMemorySecretStore();
        var options = Options.Create(new AuthOptions());
        Assert.Throws<InvalidOperationException>(() =>
            new JwtTokenService(new JwtKeyProvider(store, options, TimeProvider.System), options, TimeProvider.System).Issue("a", "A", ["FileAuditAdmins"]));

        store.Set("JwtSigningKey", new byte[8]);
        Assert.Throws<InvalidOperationException>(() =>
            new JwtTokenService(new JwtKeyProvider(store, options, TimeProvider.System), options, TimeProvider.System).Issue("a", "A", []));

        store.Set("JwtSigningKey", System.Text.Encoding.UTF8.GetBytes(TestApp.SigningKey));
        var issued = new JwtTokenService(new JwtKeyProvider(store, options, TimeProvider.System), options, TimeProvider.System).Issue("a", "A", ["FileAuditAdmins"]);
        Assert.NotEmpty(issued.Token);
    }

    [Fact]
    public void Konfigurations_SecretStore_liest_Secrets_Abschnitt()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Secrets:JwtSigningKey"] = "abc" }).Build();
        var sut = new ConfigurationSecretStore(config);

        Assert.Equal("abc"u8.ToArray(), sut.Get("JwtSigningKey"));
        Assert.Null(sut.Get("Fehlt"));
        Assert.Throws<NotSupportedException>(() => sut.Set("x", [1]));
    }
}
