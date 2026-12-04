using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SmbFileAuditMonitor.WebApp.Events;
using SmbFileAuditMonitor.WebApp.Servers;
using SmbFileAuditMonitor.WebApp.Tests.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Servers;

/// <summary>Fake für Lese- und Schreibzugriff auf Server und Freigaben (Speicher statt SQL).</summary>
internal sealed class FakeServerStore : IServerOverviewQuery, IServerAdmin
{
    private static readonly DateTimeOffset Beat = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

    public List<ServerDto> Servers { get; } =
    [
        new(1, "FS01", "FS01", "Online", Beat, "1.0.0", Beat.AddHours(-1), 2, 0, false),
        new(2, "FS02", "FS02", "Offline", Beat.AddHours(-3), "1.0.0", null, 1, 1, false),
    ];

    public List<ShareDto> Shares { get; } =
    [
        new(10, 1, "FS01", @"\\FS01\Finance", "Finance", true, false, true, false, Beat, Beat, new AuditStatusDto("Ok", "None", Beat)),
        new(11, 1, "FS01", @"\\FS01\Archiv", "Archiv", true, true, true, false, null, null, new AuditStatusDto("Unresolved", "Critical", null)),
        new(12, 2, "FS02", @"\\FS02\Plaene", "Plaene", true, false, true, false, null, null, new AuditStatusDto("AuditingNotConfigured", "Critical", Beat)),
    ];

    public string? ServerSourceIp { get; private set; }

    public string? ShareSourceIp { get; private set; }

    public int? LastServerFilter { get; private set; }

    public (int Id, string Actor, UpdateServerDto Dto)? ServerUpdate { get; private set; }

    public (int Id, string Actor, UpdateShareDto Dto)? ShareUpdate { get; private set; }

    public Task<IReadOnlyList<ServerDto>> GetServersAsync(CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyList<ServerDto>>(Servers);

    public Task<ServerDto?> GetServerAsync(int id, CancellationToken cancellationToken) =>
        Task.FromResult(Servers.FirstOrDefault(s => s.Id == id));

    public Task<IReadOnlyList<ShareDto>> GetSharesAsync(int? serverId, CancellationToken cancellationToken)
    {
        LastServerFilter = serverId;
        return Task.FromResult<IReadOnlyList<ShareDto>>(Shares.Where(s => serverId is null || s.ServerId == serverId).ToList());
    }

    public Task<ShareDto?> GetShareAsync(int id, CancellationToken cancellationToken) =>
        Task.FromResult(Shares.FirstOrDefault(s => s.Id == id));

    public Task<bool> UpdateServerAsync(int id, UpdateServerDto dto, string actor, string? sourceIp, CancellationToken cancellationToken)
    {
        ServerSourceIp = sourceIp;
        ServerUpdate = (id, actor, dto);
        return Task.FromResult(Servers.Any(s => s.Id == id));
    }

    public Task<bool> UpdateShareAsync(int id, UpdateShareDto dto, string actor, string? sourceIp, CancellationToken cancellationToken)
    {
        ShareSourceIp = sourceIp;
        ShareUpdate = (id, actor, dto);
        return Task.FromResult(Shares.Any(s => s.Id == id));
    }
}

/// <summary>Testinstanz der WebApp mit Fake-Speicher statt SQL.</summary>
internal static class ServersTestApp
{
    public static WebApplicationFactory<Program> Create(FakeServerStore store, Dictionary<string, string?>? settings = null) =>
        EventsTestApp.Create(new FakeLedger(), settings).WithWebHostBuilder(b => b.ConfigureTestServices(s =>
        {
            s.RemoveAll<IServerOverviewQuery>();
            s.RemoveAll<IServerAdmin>();
            s.AddSingleton<IServerOverviewQuery>(store);
            s.AddSingleton<IServerAdmin>(store);
        }));
}
