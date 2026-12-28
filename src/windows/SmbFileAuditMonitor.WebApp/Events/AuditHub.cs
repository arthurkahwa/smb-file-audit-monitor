using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.Shared.Telemetry;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Privacy;

namespace SmbFileAuditMonitor.WebApp.Events;

/// <summary>Gruppennamen des Hubs; nie aus Client-Text, sondern nur aus validierten Zahlen gebildet.</summary>
public static class AuditGroups
{
    /// <summary>Alle Ereignisse.</summary>
    public const string All = "audit:all";

    /// <summary>Ereignisse eines Servers.</summary>
    public static string Server(int serverId) => $"audit:server:{serverId}";

    /// <summary>Ereignisse einer Freigabe.</summary>
    public static string Share(int shareId) => $"audit:share:{shareId}";
}

/// <summary>
/// Live-Hub unter <c>/hubs/audit</c>. Nur Auditor/Admin. Server → Client: <c>ReceiveAuditEvent</c> (<see cref="EventDto"/>,
/// <see cref="EventDto.Id"/> ist die Sequenz). Client → Server: <c>SubscribeToAll</c>, <c>SubscribeToServer</c>,
/// <c>SubscribeToShare</c> (+ Unsubscribe) und <c>Resume(lastSeenId)</c> für das Gap-Replay nach einem Reconnect.
/// Gruppen gehen bei einem Reconnect verloren: der Client abonniert nach <c>onreconnected</c> neu und ruft dann <c>Resume</c>.
/// </summary>
[Authorize(Policy = AuthPolicies.Auditor)]
public sealed class AuditHub(
    ILedgerTail tail,
    IOptionsMonitor<EventFeedOptions> options,
    TimeProvider time,
    AuditMetrics metrics,
    ISubjectNameLookup names,
    IAppAuditLog audit) : Hub
{
    private const int MaxGroupsPerConnection = 64;
    private const string GroupsKey = "groups";

    private readonly EventFeedOptions _options = options.CurrentValue.Normalized();

    /// <inheritdoc />
    public override async Task OnConnectedAsync()
    {
        // Der Feed liefert Klarnamen: ein Eintrag je Verbindung (nicht je Zeile); scheitert er, kommt keine Verbindung zustande
        await SubjectNameDisclosure.AuditFeedConnectAsync(
            audit, Context.User, Context.GetHttpContext()?.Connection.RemoteIpAddress?.ToString(), Context.ConnectionAborted).ConfigureAwait(false);
        metrics.SignalRConnected();
        await base.OnConnectedAsync().ConfigureAwait(false);
    }

    /// <inheritdoc />
    public override Task OnDisconnectedAsync(Exception? exception)
    {
        metrics.SignalRDisconnected();
        return base.OnDisconnectedAsync(exception);
    }

    /// <summary>Alle Ereignisse abonnieren.</summary>
    public Task SubscribeToAll() => JoinAsync(AuditGroups.All);

    /// <summary>Alle Ereignisse beenden.</summary>
    public Task UnsubscribeFromAll() => LeaveAsync(AuditGroups.All);

    /// <summary>Ereignisse eines Servers abonnieren.</summary>
    public Task SubscribeToServer(int serverId) => JoinAsync(AuditGroups.Server(RequireId(serverId)));

    /// <summary>Ereignisse eines Servers beenden.</summary>
    public Task UnsubscribeFromServer(int serverId) => LeaveAsync(AuditGroups.Server(RequireId(serverId)));

    /// <summary>Ereignisse einer Freigabe abonnieren.</summary>
    public Task SubscribeToShare(int shareId) => JoinAsync(AuditGroups.Share(RequireId(shareId)));

    /// <summary>Ereignisse einer Freigabe beenden.</summary>
    public Task UnsubscribeFromShare(int shareId) => LeaveAsync(AuditGroups.Share(RequireId(shareId)));

    /// <summary>Gap-Replay: liefert alles nach <paramref name="lastSeenId"/> (begrenzt) oder verlangt ein Neuladen über REST.</summary>
    public async Task<ReplayResult> Resume(long lastSeenId)
    {
        if (lastSeenId < 0)
        {
            throw new HubException("Ungültige Position.");
        }

        var visibleUntil = time.GetUtcNow().UtcDateTime.AddMilliseconds(-_options.SettleMs);
        var result = await GapReplay.ReplayAsync(lastSeenId, tail, visibleUntil, _options.ReplayMax, Context.ConnectionAborted).ConfigureAwait(false);
        var named = await result.Events.WithNamesAsync(names, Context.ConnectionAborted).ConfigureAwait(false);
        await SubjectNameDisclosure.AuditAsync(
            audit, Context.User, "feed-resume", named.Select(e => e.SubjectId).Distinct().Count(),
            Context.GetHttpContext()?.Connection.RemoteIpAddress?.ToString(), Context.ConnectionAborted).ConfigureAwait(false);
        return result with { Events = named };
    }

    private static int RequireId(int id) => id >= 1 ? id : throw new HubException("Ungültige Kennung.");

    private HashSet<string> Joined()
    {
        if (!Context.Items.TryGetValue(GroupsKey, out var existing) || existing is not HashSet<string> set)
        {
            set = new HashSet<string>(StringComparer.Ordinal);
            Context.Items[GroupsKey] = set;
        }

        return set;
    }

    private async Task JoinAsync(string group)
    {
        var joined = Joined();
        if (!joined.Contains(group) && joined.Count >= MaxGroupsPerConnection)
        {
            throw new HubException("Zu viele Abonnements.");
        }

        await Groups.AddToGroupAsync(Context.ConnectionId, group, Context.ConnectionAborted).ConfigureAwait(false);
        joined.Add(group);
    }

    private async Task LeaveAsync(string group)
    {
        await Groups.RemoveFromGroupAsync(Context.ConnectionId, group, Context.ConnectionAborted).ConfigureAwait(false);
        Joined().Remove(group);
    }
}
