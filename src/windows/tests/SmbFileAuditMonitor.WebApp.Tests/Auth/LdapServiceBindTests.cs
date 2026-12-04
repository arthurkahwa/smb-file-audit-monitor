using System.DirectoryServices.Protocols;
using System.Text;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Tests.Support;

namespace SmbFileAuditMonitor.WebApp.Tests.Auth;

/// <summary>Dienst-Bind für LDAP-Abfragen: mit Bind-Geheimnissen einfacher Bind, ohne sie das Prozesskonto (gMSA, #37).</summary>
public sealed class LdapServiceBindTests
{
    private static readonly AuthOptions.LdapOptions Ldap = new();

    [Fact]
    public void Ohne_Bind_Geheimnisse_bindet_der_Dienst_als_eigenes_Prozesskonto()
    {
        var bind = LdapServiceBind.Resolve(Ldap, new InMemorySecretStore());

        Assert.Equal(AuthType.Negotiate, bind.AuthType);
        Assert.Null(bind.Credential);
    }

    [Fact]
    public void Mit_Bind_Geheimnissen_bindet_der_Dienst_einfach_mit_diesen()
    {
        var secrets = new InMemorySecretStore();
        secrets.Set(Ldap.BindUserSecret, Encoding.UTF8.GetBytes("leser@beispiel.test"));
        secrets.Set(Ldap.BindPasswordSecret, Encoding.UTF8.GetBytes("kennwort"));

        var bind = LdapServiceBind.Resolve(Ldap, secrets);

        Assert.Equal(AuthType.Basic, bind.AuthType);
        Assert.NotNull(bind.Credential);
        Assert.Equal("leser@beispiel.test", bind.Credential.UserName);
        Assert.Equal("kennwort", bind.Credential.Password);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Nur_eines_der_beiden_Bind_Geheimnisse_ist_ein_Konfigurationsfehler(bool nurBenutzer)
    {
        var secrets = new InMemorySecretStore();
        secrets.Set(nurBenutzer ? Ldap.BindUserSecret : Ldap.BindPasswordSecret, Encoding.UTF8.GetBytes("x"));

        var ex = Assert.Throws<InvalidOperationException>(() => LdapServiceBind.Resolve(Ldap, secrets));

        Assert.Contains(nurBenutzer ? Ldap.BindPasswordSecret : Ldap.BindUserSecret, ex.Message, StringComparison.Ordinal);
    }
}
