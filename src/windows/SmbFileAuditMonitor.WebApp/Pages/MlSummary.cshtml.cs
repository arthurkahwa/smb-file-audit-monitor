using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SmbFileAuditMonitor.WebApp.Dtos;
using SmbFileAuditMonitor.WebApp.Services;

namespace SmbFileAuditMonitor.WebApp.Pages;

/// <summary>ML-Erkenntnisse-Zusammenfassung.</summary>
public class MlSummaryModel : PageModel
{
    private readonly IMlSummaryService _mlSummaryService;
    public MlSummaryDto? Summary { get; private set; }

    public MlSummaryModel(IMlSummaryService mlSummaryService)
    {
        _mlSummaryService = mlSummaryService;
    }

    public async Task OnGet()
    {
        Summary = await _mlSummaryService.GetSummaryAsync().ConfigureAwait(false);
    }
}
