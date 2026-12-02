using SmbFileAuditMonitor.WebApp.Servers;

namespace SmbFileAuditMonitor.WebApp.Tests.Servers;

/// <summary>Ableitung von Server-Status und Audit-Konfigurationsstatus (Issue #27).</summary>
public sealed class ServerHealthTests
{
    private static readonly DateTime Now = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(30);

    [Theory]
    [InlineData(0, true, "Online")]
    [InlineData(60, true, "Online")] // genau 2 x Intervall zählt noch als online
    [InlineData(61, true, "Offline")]
    [InlineData(3600, true, "Offline")]
    [InlineData(5, false, "Disabled")] // deaktiviert schlägt jeden Herzschlag
    public void Server_Status_aus_Herzschlag(int secondsAgo, bool enabled, string expected)
    {
        var status = ServerHealth.ServerStatus(enabled, Now.AddSeconds(-secondsAgo), Now, Interval);

        Assert.Equal(expected, status);
    }

    [Fact]
    public void Server_ohne_Herzschlag_ist_offline()
    {
        Assert.Equal("Offline", ServerHealth.ServerStatus(true, null, Now, Interval));
    }

    [Fact]
    public void Herzschlag_in_der_Zukunft_gilt_als_online()
    {
        // Uhrabweichung zwischen Web- und SQL-Server darf keinen Fehlalarm auslösen
        Assert.Equal("Online", ServerHealth.ServerStatus(true, Now.AddSeconds(5), Now, Interval));
    }

    public static TheoryData<ShareCheck?, bool, bool, string, string> AuditCases => new()
    {
        { new ShareCheck(true, true, true, null), true, false, "Ok", "None" },
        { new ShareCheck(false, true, true, null), true, false, "AuditingNotConfigured", "Critical" },
        { new ShareCheck(true, false, true, null), true, false, "AuditingNotConfigured", "Critical" },
        { new ShareCheck(true, true, true, null), true, true, "Unresolved", "Critical" },
        { new ShareCheck(false, false, false, null), true, true, "Unresolved", "Critical" }, // Unresolved hat Vorrang
        { new ShareCheck(true, true, false, null), true, false, "Unreachable", "Critical" },
        { new ShareCheck(false, false, false, null), true, false, "Unreachable", "Critical" }, // unerreichbar erklärt fehlende SACL
        { new ShareCheck(true, true, true, false), true, false, "FileShareAuditPolicyMissing", "Warning" },
        { new ShareCheck(true, true, true, true), true, false, "Ok", "None" },
        { null, true, false, "NotChecked", "Warning" },
        { new ShareCheck(false, false, true, null), false, false, "Disabled", "None" },
        { null, false, true, "Disabled", "None" },
    };

    [Theory]
    [MemberData(nameof(AuditCases))]
    public void Audit_Zustand_und_Schwere(ShareCheck? check, bool enabled, bool unresolved, string state, string severity)
    {
        var (s, sev) = ServerHealth.AuditState(enabled, unresolved, check);

        Assert.Equal((state, severity), (s, sev));
    }
}
