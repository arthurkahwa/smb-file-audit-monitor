using Microsoft.AspNetCore.SignalR;

namespace SmbFileAuditMonitor.WebApp.Features.Notifications;

/// <summary>SignalR-Hub für Echtzeit-Benachrichtigungen an Browser und iPad (Spec Component 7).</summary>
public class NotificationHub : Hub
{
    /// <summary>Abonnieren von Ereignissen für einen bestimmten Server.</summary>
    public async Task SubscribeToServerEvents(string serverId)
    {
        await Groups.AddToGroupAsync(Context.ConnectionId, $"server-{serverId}").ConfigureAwait(false);
    }

    /// <summary>Abonnement für einen Server aufheben.</summary>
    public async Task UnsubscribeFromServerEvents(string serverId)
    {
        await Groups.RemoveFromGroupAsync(Context.ConnectionId, $"server-{serverId}").ConfigureAwait(false);
    }

    /// <summary>Sendet ein Ereignis an alle Clients eines Servers.</summary>
    public static async Task PushEventToServer(string serverId, object eventData, IHubContext<NotificationHub> context)
    {
        await context.Clients.Group($"server-{serverId}").SendAsync("ReceiveEvent", eventData).ConfigureAwait(false);
    }

    /// <summary>Sendet einen Tamper-Alarm an alle Clients.</summary>
    public static async Task PushTamperAlert(string alertMessage, IHubContext<NotificationHub> context)
    {
        await context.Clients.All.SendAsync("ReceiveTamperAlert", alertMessage).ConfigureAwait(false);
    }
}
