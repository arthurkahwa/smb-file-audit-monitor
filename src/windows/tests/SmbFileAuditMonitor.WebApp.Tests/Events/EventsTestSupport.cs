using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SmbFileAuditMonitor.WebApp.Events;
using SmbFileAuditMonitor.WebApp.Tests.Support;

namespace SmbFileAuditMonitor.WebApp.Tests.Events;

/// <summary>Fake für Abfrage und Ledger-Tail: hält Zeilen im Speicher und merkt sich die letzte Filterung.</summary>
internal sealed class FakeLedger : IEventLogQuery, ILedgerTail
{
    private readonly List<EventDto> _rows = [];

    public EventFilter? LastFilter { get; private set; }

    public int PageCalls { get; private set; }

    public FakeLedger Add(params EventDto[] rows)
    {
        _rows.AddRange(rows);
        return this;
    }

    public Task<EventPage> GetPageAsync(EventFilter filter, CancellationToken cancellationToken)
    {
        LastFilter = filter;
        PageCalls++;
        var items = _rows.Where(r => filter.BeforeId is null || r.Id < filter.BeforeId).OrderByDescending(r => r.Id)
            .Take(filter.PageSize + 1).ToList();
        var more = items.Count > filter.PageSize;
        if (more)
        {
            items.RemoveAt(items.Count - 1);
        }

        return Task.FromResult(new EventPage(items, more ? items[^1].Id : null));
    }

    public Task<EventLookups> GetLookupsAsync(CancellationToken cancellationToken) =>
        Task.FromResult(new EventLookups([new LookupItem(1, "FS01")], [new ShareLookupItem(1, "Finance", 1)]));

    public Task<IReadOnlyList<EventDto>> ReadAfterAsync(long afterId, int limit, DateTime visibleUntilUtc, CancellationToken cancellationToken)
    {
        IReadOnlyList<EventDto> result = _rows.Where(r => r.Id > afterId).OrderBy(r => r.Id).Take(limit).ToList();
        return Task.FromResult(result);
    }

    public Task<long> GetMaxIdAsync(CancellationToken cancellationToken) =>
        Task.FromResult(_rows.Count == 0 ? 0 : _rows.Max(r => r.Id));

    public static EventDto Row(long id, string action = "Create", int serverId = 1, int shareId = 1, string? risk = null, long subjectId = 42) => new(
        id, new DateTimeOffset(2026, 1, 1, 10, 0, 0, TimeSpan.Zero).AddSeconds(id), action, $@"\\FS01\Finance\datei{id}.xlsx", false, null,
        serverId, "FS01", shareId, "Finance", "Matched", 0.9, subjectId, risk, risk is null ? null : 0.8, risk is null ? null : true);
}

/// <summary>Testinstanz der WebApp mit Fake-Ledger statt SQL.</summary>
internal static class EventsTestApp
{
    public static FakeLdapAuthenticator Directory() => new FakeLdapAuthenticator()
        .AddUser("anna", "pw-anna", "Anna Admin", "FileAuditAdmins")
        .AddUser("olaf", "pw-olaf", "Olaf Auditor", "SecurityAuditors")
        .AddUser("nina", "pw-nina", "Nina Nobody", "Domain Users");

    public static WebApplicationFactory<Program> Create(FakeLedger ledger, Dictionary<string, string?>? settings = null) =>
        TestApp.Create(Directory(), settings).WithWebHostBuilder(b => b.ConfigureTestServices(s =>
        {
            s.RemoveAll<IEventLogQuery>();
            s.RemoveAll<ILedgerTail>();
            s.AddSingleton<IEventLogQuery>(ledger);
            s.AddSingleton<ILedgerTail>(ledger);
        }));

    public static async Task<HttpClient> ClientAsync(WebApplicationFactory<Program> app, string user)
    {
        using var anon = app.CreateClient();
        var token = await TestApp.LoginAsync(anon, user, "pw-" + user);
        return app.WithBearer(token);
    }
}
