using Microsoft.EntityFrameworkCore;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.WebApp.Dtos;

namespace SmbFileAuditMonitor.WebApp.Services;

/// <summary>Schnittstelle für Event-Datenzugriff.</summary>
public interface IEventStore
{
    Task<PaginatedList<FileAuditEventDto>> QueryAsync(AuditFilterDto filter);
    Task<FileAuditEventDto?> GetByIdAsync(long id);
    Task<long> CountEventsTodayAsync(int? serverId);
    Task<long> CountEventsThisWeekAsync(int? serverId);
}

/// <summary>Einfache paginierte Liste.</summary>
public sealed class PaginatedList<T>
{
    public List<T> Items { get; }
    public int TotalCount { get; }
    public int Page { get; }
    public int PageSize { get; }
    public int TotalPages => (int)Math.Ceiling((double)TotalCount / PageSize);

    public PaginatedList(List<T> items, int totalCount, int page, int pageSize)
    {
        Items = items;
        TotalCount = totalCount;
        Page = page;
        PageSize = pageSize;
    }
}
