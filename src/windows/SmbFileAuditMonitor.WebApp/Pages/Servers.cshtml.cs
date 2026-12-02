using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SmbFileAuditMonitor.WebApp.Dtos;
using SmbFileAuditMonitor.WebApp.Services;

namespace SmbFileAuditMonitor.WebApp.Pages;

/// <summary>Server-Gesundheitsseite.</summary>
public class ServersModel : PageModel
{
    private readonly IServerStore _serverStore;
    public IReadOnlyList<MonitoredServerDto> Servers { get; private set; } = [];

    public ServersModel(IServerStore serverStore)
    {
        _serverStore = serverStore;
    }

    public async Task OnGet()
    {
        Servers = await _serverStore.GetAllAsync().ConfigureAwait(false);
    }
}
