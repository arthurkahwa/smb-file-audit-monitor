using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SmbFileAuditMonitor.WebApp.Dtos;
using SmbFileAuditMonitor.WebApp.Services;

namespace SmbFileAuditMonitor.WebApp.Pages;

/// <summary>Freigabenübersichtsseite.</summary>
public class SharesModel : PageModel
{
    private readonly IShareStore _shareStore;
    public IReadOnlyList<MonitoredShareDto> Shares { get; private set; } = [];

    public SharesModel(IShareStore shareStore)
    {
        _shareStore = shareStore;
    }

    public async Task OnGet()
    {
        Shares = await _shareStore.GetAllAsync().ConfigureAwait(false);
    }
}
