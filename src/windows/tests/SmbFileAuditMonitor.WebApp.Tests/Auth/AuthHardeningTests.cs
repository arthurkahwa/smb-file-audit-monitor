using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.Shared.Secrets;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Tests.Support;

namespace SmbFileAuditMonitor.WebApp.Tests.Auth;

/// <summary>Issue #61: Schlüssel-Cache, Negativ-Cache/Single-Flight der Gruppenauflösung, JWT-Sperrliste.</summary>
public sealed class AuthHardeningTests
{
    private static readonly DateTimeOffset Start = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);

    private sealed class CountingStore : ISecretStore
    {
        public int Reads { get; private set; }

        public bool Fail { get; set; }

        public byte[]? Get(string name)
        {
            Reads++;
            if (Fail)
            {
                throw new IOException("gesperrt");
            }

            return name == "JwtSigningKey" ? new byte[32] : null;
        }

        public void Set(string name, byte[] value) => throw new NotSupportedException();

        public bool Remove(string name) => throw new NotSupportedException();
    }

    [Fact]
    public void Schluessel_werden_gecacht_statt_pro_Aufruf_gelesen()
    {
        var store = new CountingStore();
        var sut = new JwtKeyProvider(store, Options.Create(new AuthOptions()), new MutableTimeProvider(Start));

        for (var i = 0; i < 50; i++)
        {
            _ = sut.SigningKey();
            _ = sut.ValidationKeys();
        }

        Assert.Equal(2, store.Reads); // einmal aktueller + einmal vorheriger Schlüssel
    }

    [Fact]
    public void Schluessel_werden_nach_Ablauf_der_TTL_neu_gelesen()
    {
        var store = new CountingStore();
        var time = new MutableTimeProvider(Start);
        var sut = new JwtKeyProvider(store, Options.Create(new AuthOptions()), time);
        _ = sut.SigningKey();

        time.Now = Start.AddSeconds(61);
        _ = sut.SigningKey();

        Assert.Equal(4, store.Reads);
    }

    [Fact]
    public void Lesefehler_nach_erfolgreichem_Laden_liefert_den_letzten_guten_Schluessel()
    {
        var store = new CountingStore();
        var time = new MutableTimeProvider(Start);
        var sut = new JwtKeyProvider(store, Options.Create(new AuthOptions()), time);
        var first = sut.SigningKey();

        store.Fail = true;
        time.Now = Start.AddSeconds(120);

        Assert.Same(first, sut.SigningKey());
        Assert.Single(sut.ValidationKeys());
    }

    private static LdapRoleGroupDirectory Directory(Func<ResolvedGroups> resolver, MutableTimeProvider time) =>
        new(Options.Create(new AuthOptions()), new InMemorySecretStore(), time, NullLogger<LdapRoleGroupDirectory>.Instance, resolver);

    [Fact]
    public async Task Fehlgeschlagene_Aufloesung_wird_kurz_negativ_gecacht()
    {
        var calls = 0;
        var time = new MutableTimeProvider(Start);
        var sut = Directory(() => { calls++; throw new InvalidOperationException("DC weg"); }, time);

        for (var i = 0; i < 5; i++)
        {
            var result = await sut.ResolveAsync(CancellationToken.None);
            Assert.Null(result.Admin);
        }

        Assert.Equal(1, calls);

        time.Now = Start.AddSeconds(31);
        _ = await sut.ResolveAsync(CancellationToken.None);
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task Parallele_Aufloesungen_teilen_sich_einen_LDAP_Abruf()
    {
        var calls = 0;
        using var release = new ManualResetEventSlim();
        var sut = Directory(() => { Interlocked.Increment(ref calls); release.Wait(); return new ResolvedGroups(null, null); }, new MutableTimeProvider(Start));

        var tasks = Enumerable.Range(0, 10).Select(_ => sut.ResolveAsync(CancellationToken.None)).ToArray();
        await Task.Delay(200);
        release.Set();
        await Task.WhenAll(tasks);

        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task Sperrliste_sperrt_einzelnes_Token_bis_zu_dessen_Ablauf()
    {
        var time = new MutableTimeProvider(Start);
        var sut = new JwtRevocationList(new InMemoryJwtRevocationStore(), time, NullLogger<JwtRevocationList>.Instance);

        Assert.False(await sut.IsRevokedAsync("a", "anna", Start, CancellationToken.None));
        await sut.RevokeAsync("a", Start.AddHours(1), CancellationToken.None);

        Assert.True(await sut.IsRevokedAsync("a", "anna", Start, CancellationToken.None));
        Assert.False(await sut.IsRevokedAsync("b", "anna", Start, CancellationToken.None));
    }

    [Fact]
    public async Task Sperrliste_sperrt_alle_frueher_ausgestellten_Token_eines_Benutzers()
    {
        var time = new MutableTimeProvider(Start);
        var sut = new JwtRevocationList(new InMemoryJwtRevocationStore(), time, NullLogger<JwtRevocationList>.Instance);

        await sut.RevokeUserAsync("Anna", CancellationToken.None);

        Assert.True(await sut.IsRevokedAsync("x", "anna", Start.AddMinutes(-5), CancellationToken.None));
        Assert.False(await sut.IsRevokedAsync("x", "anna", Start.AddMinutes(5), CancellationToken.None));
        Assert.False(await sut.IsRevokedAsync("x", "olaf", Start.AddMinutes(-5), CancellationToken.None));
    }

    private static FakeLdapAuthenticator Ldap() => new FakeLdapAuthenticator()
        .AddUser("anna", "pw-anna", "Anna Admin", "FileAuditAdmins")
        .AddUser("olaf", "pw-olaf", "Olaf Auditor", "SecurityAuditors");

    [Fact]
    public async Task Logout_sperrt_das_eigene_Token_sofort()
    {
        await using var app = TestApp.Create(Ldap());
        var token = await TestApp.LoginAsync(app.CreateClient(), "anna", "pw-anna");
        using var client = app.WithBearer(token);
        using var before = await client.GetAsync(new Uri("/api/me", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, before.StatusCode);

        using var logout = await client.PostAsync(new Uri("/api/auth/logout", UriKind.Relative), null);
        Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);

        using var after = await client.GetAsync(new Uri("/api/me", UriKind.Relative));
        Assert.Equal(HttpStatusCode.Unauthorized, after.StatusCode);
    }

    [Fact]
    public async Task Admin_kann_alle_Token_eines_Benutzers_sperren_Auditor_nicht()
    {
        await using var app = TestApp.Create(Ldap());
        var anna = await TestApp.LoginAsync(app.CreateClient(), "anna", "pw-anna");
        var olaf = await TestApp.LoginAsync(app.CreateClient(), "olaf", "pw-olaf");
        using var annaClient = app.WithBearer(anna);
        using var olafClient = app.WithBearer(olaf);

        using var denied = await olafClient.PostAsync(new Uri("/api/admin/auth/revoke/anna", UriKind.Relative), null);
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);

        await Task.Delay(1100); // iat hat Sekundenauflösung
        using var ok = await annaClient.PostAsync(new Uri("/api/admin/auth/revoke/olaf", UriKind.Relative), null);
        Assert.Equal(HttpStatusCode.NoContent, ok.StatusCode);

        using var after = await olafClient.GetAsync(new Uri("/api/me", UriKind.Relative));
        Assert.Equal(HttpStatusCode.Unauthorized, after.StatusCode);
    }
}
