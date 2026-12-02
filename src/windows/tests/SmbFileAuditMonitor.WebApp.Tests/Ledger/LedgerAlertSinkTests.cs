using Microsoft.AspNetCore.SignalR;
using SmbFileAuditMonitor.Shared.Ledger;
using SmbFileAuditMonitor.WebApp.Events;
using SmbFileAuditMonitor.WebApp.Ledger;

namespace SmbFileAuditMonitor.WebApp.Tests.Ledger;

/// <summary>Weitergabe der Ledger-Ergebnisse an alle verbundenen Administratoren (Spec: LedgerTamperAlert / LedgerVerified).</summary>
public sealed class LedgerAlertSinkTests
{
    private sealed class Proxy : IClientProxy
    {
        public List<(string Method, object?[] Args)> Sent { get; } = [];

        public Task SendCoreAsync(string method, object?[] args, CancellationToken cancellationToken = default)
        {
            Sent.Add((method, args));
            return Task.CompletedTask;
        }
    }

    private sealed class FakeClients(Proxy all) : IHubClients
    {
        public IClientProxy All => all;
        public IClientProxy AllExcept(IReadOnlyList<string> excludedConnectionIds) => all;
        public IClientProxy Client(string connectionId) => all;
        public IClientProxy Clients(IReadOnlyList<string> connectionIds) => all;
        public IClientProxy Group(string groupName) => all;
        public IClientProxy GroupExcept(string groupName, IReadOnlyList<string> excludedConnectionIds) => all;
        public IClientProxy Groups(IReadOnlyList<string> groupNames) => all;
        public IClientProxy User(string userId) => all;
        public IClientProxy Users(IReadOnlyList<string> userIds) => all;
    }

    private sealed class Context(Proxy all) : IHubContext<AuditHub>
    {
        public IHubClients Clients { get; } = new FakeClients(all);
        public IGroupManager Groups => throw new NotSupportedException();
    }

    private static LedgerVerificationResult Result(bool ok) =>
        new(ok, new DateTime(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc), LedgerTriggers.OnDemand, "share", ok ? null : "Abweichung", 10);

    [Fact]
    public async Task Manipulation_gehtAlsLedgerTamperAlertAnAlle()
    {
        var proxy = new Proxy();
        var sink = new SignalRLedgerAlertSink(new Context(proxy), Microsoft.Extensions.Options.Options.Create(new LedgerOptions()));

        await sink.TamperDetectedAsync(Result(false), CancellationToken.None);

        var (method, args) = Assert.Single(proxy.Sent);
        Assert.Equal("LedgerTamperAlert", method);
        var dto = Assert.IsType<LedgerVerificationDto>(args[0]);
        Assert.False(dto.Succeeded);
        Assert.Equal("Abweichung", dto.FailureDetail);
    }

    [Fact]
    public async Task Erfolg_gehtAlsLedgerVerifiedAnAlle()
    {
        var proxy = new Proxy();
        var sink = new SignalRLedgerAlertSink(new Context(proxy), Microsoft.Extensions.Options.Options.Create(new LedgerOptions()));

        await sink.VerifiedAsync(Result(true), CancellationToken.None);

        Assert.Equal("LedgerVerified", Assert.Single(proxy.Sent).Method);
    }

    [Fact]
    public async Task AlarmAbgeschaltet_sendetKeinenTamperAlert()
    {
        var proxy = new Proxy();
        var options = Microsoft.Extensions.Options.Options.Create(new LedgerOptions { AlertOnVerificationFailure = false });

        await new SignalRLedgerAlertSink(new Context(proxy), options).TamperDetectedAsync(Result(false), CancellationToken.None);

        Assert.Empty(proxy.Sent);
    }
}
