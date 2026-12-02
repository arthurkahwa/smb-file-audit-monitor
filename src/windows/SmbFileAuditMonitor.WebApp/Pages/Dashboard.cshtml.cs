using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SmbFileAuditMonitor.WebApp.Dtos;
using SmbFileAuditMonitor.WebApp.Services;

namespace SmbFileAuditMonitor.WebApp.Pages;

/// <summary>Dashboard-Seite: Ereignisprotokoll mit Filtern und Paginierung.</summary>
public class DashboardModel : PageModel
{
    private readonly IEventStore _eventStore;
    private readonly IServerStore _serverStore;

    public IReadOnlyList<MonitoredServerDto> Servers { get; private set; } = [];
    public PaginatedList<FileAuditEventDto>? Events { get; set; }

    public DashboardModel(IEventStore eventStore, IServerStore serverStore)
    {
        _eventStore = eventStore;
        _serverStore = serverStore;
    }

    public async Task OnGet()
    {
        Servers = await _serverStore.GetAllAsync().ConfigureAwait(false);
        var filter = new AuditFilterDto { Page = 1, PageSize = 50 };
        Events = await _eventStore.QueryAsync(filter).ConfigureAwait(false);
    }
}
