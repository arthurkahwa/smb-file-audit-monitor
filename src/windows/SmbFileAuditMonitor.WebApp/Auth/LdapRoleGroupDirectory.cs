using System.DirectoryServices.Protocols;
using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.Shared.Secrets;

namespace SmbFileAuditMonitor.WebApp.Auth;

/// <summary>
/// Löst die konfigurierten Gruppennamen (ohne Domänenpräfix) per Dienstkonto zu DN und SID auf. Gesucht wird unter
/// <c>Auth:Ldap:BaseDn</c> nur nach Sicherheitsgruppen; es muss genau ein Treffer existieren, sonst gibt es keine Rolle
/// (fail closed). Erfolgreiche Auflösungen werden mit TTL gecacht, Fehler kurz negativ
/// (<c>GroupFailureCacheSeconds</c>); parallele Aufrufe teilen sich einen Abruf (Single-Flight).
/// </summary>
public sealed partial class LdapRoleGroupDirectory(
    IOptions<AuthOptions> options,
    ISecretStore secrets,
    TimeProvider time,
    ILogger<LdapRoleGroupDirectory> log,
    Func<ResolvedGroups>? resolver = null) : IRoleGroupDirectory
{
    private const string SecurityGroupFlag = "1.2.840.113556.1.4.803:=2147483648";

    private readonly object _gate = new();
    private (DateTimeOffset ExpiresOn, ResolvedGroups Groups)? _cache;
    private Task<ResolvedGroups>? _inFlight;

    /// <inheritdoc />
    public Task<ResolvedGroups> ResolveAsync(CancellationToken cancellationToken)
    {
        Task<ResolvedGroups> pending;
        lock (_gate)
        {
            if (_cache is { } c && c.ExpiresOn > time.GetUtcNow())
            {
                return Task.FromResult(c.Groups);
            }

            // Der Abruf läuft unabhängig vom Abbruch einzelner Aufrufer; alle Wartenden teilen sich das Ergebnis.
            pending = _inFlight ??= Task.Run(FetchAsync, CancellationToken.None);
        }

        return pending.WaitAsync(cancellationToken);
    }

    private Task<ResolvedGroups> FetchAsync()
    {
        ResolvedGroups groups;
        TimeSpan ttl;
        try
        {
            groups = (resolver ?? Resolve)();
            ttl = TimeSpan.FromMinutes(options.Value.Ldap.GroupCacheMinutes);
        }
#pragma warning disable CA1031 // Jede Störung bedeutet: keine Rollen (fail closed), kurz negativ gecacht.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogResolveFailed(log, ex.GetType().Name);
            groups = new ResolvedGroups(null, null);
            ttl = TimeSpan.FromSeconds(options.Value.Ldap.GroupFailureCacheSeconds);
        }

        lock (_gate)
        {
            _cache = (time.GetUtcNow().Add(ttl), groups);
            _inFlight = null;
        }

        return Task.FromResult(groups);
    }

    private ResolvedGroups Resolve()
    {
        var ldap = options.Value.Ldap;
        using var connection = LdapConnector.ConnectAsService(ldap, secrets);
        return new ResolvedGroups(
            Find(connection, ldap.BaseDn, options.Value.Groups.Admins),
            Find(connection, ldap.BaseDn, options.Value.Groups.Auditors));
    }

    private RoleGroup? Find(LdapConnection connection, string baseDn, string groupName)
    {
        if (string.IsNullOrWhiteSpace(groupName))
        {
            return null;
        }

        var request = new SearchRequest(
            baseDn,
            $"(&(objectCategory=group)(sAMAccountName={LdapText.EscapeFilter(groupName)})(groupType:{SecurityGroupFlag}))",
            SearchScope.Subtree,
            "objectSid");
        var response = (SearchResponse)connection.SendRequest(request);
        if (response.Entries.Count != 1)
        {
            LogGroupNotUnique(log, response.Entries.Count);
            return null;
        }

        var entry = response.Entries[0];
        return entry.Attributes["objectSid"]?[0] is byte[] sid
            ? new RoleGroup(entry.DistinguishedName, RoleGroupMatcher.SidToString(sid))
            : null;
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Gruppenauflösung fehlgeschlagen ({ExceptionType}); keine Rollen vergeben.")]
    private static partial void LogResolveFailed(ILogger logger, string exceptionType);

    [LoggerMessage(Level = LogLevel.Error, Message = "Konfigurierte Gruppe nicht eindeutig im AD gefunden (Treffer: {Count}); Rolle wird nicht vergeben.")]
    private static partial void LogGroupNotUnique(ILogger logger, int count);
}
