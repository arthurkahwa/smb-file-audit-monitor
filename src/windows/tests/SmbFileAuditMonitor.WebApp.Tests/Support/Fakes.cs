using SmbFileAuditMonitor.Shared.Secrets;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Health;

namespace SmbFileAuditMonitor.WebApp.Tests.Support;

/// <summary>Fake für den LDAPS-Zugriff: feste Benutzertabelle, zählt Aufrufe, kann Ausnahmen werfen.</summary>
internal sealed class FakeLdapAuthenticator : ILdapAuthenticator
{
    private readonly Dictionary<string, (string Password, string DisplayName, string[] Groups)> _users =
        new(StringComparer.OrdinalIgnoreCase);

    private int _authenticateCalls;

    public int AuthenticateCalls => _authenticateCalls;

    /// <summary>Verzögerung je Authentifizierung, um Parallelität zu erzwingen.</summary>
    public TimeSpan Delay { get; set; }

    public bool ThrowOnAuthenticate { get; set; }

    public FakeLdapAuthenticator AddUser(string userName, string password, string displayName, params string[] groups)
    {
        _users[userName] = (password, displayName, groups);
        return this;
    }

    public void SetGroups(string userName, params string[] groups) =>
        _users[userName] = (_users[userName].Password, _users[userName].DisplayName, groups);

    public async Task<LdapUser?> AuthenticateAsync(string userName, string password, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _authenticateCalls);
        if (Delay > TimeSpan.Zero)
        {
            await Task.Delay(Delay, cancellationToken);
        }

        if (ThrowOnAuthenticate)
        {
            throw new InvalidOperationException("geheimes-detail-ldap-down");
        }

        return _users.TryGetValue(userName, out var u) && u.Password == password
            ? new LdapUser(userName, u.DisplayName, u.Groups)
            : null;
    }

    public Task<LdapUser?> LookupAsync(string userName, CancellationToken cancellationToken) =>
        Task.FromResult(_users.TryGetValue(userName, out var u) ? new LdapUser(userName, u.DisplayName, u.Groups) : null);
}

internal sealed class FixedGroupDirectory(ResolvedGroups groups) : IRoleGroupDirectory
{
    public Task<ResolvedGroups> ResolveAsync(CancellationToken cancellationToken) => Task.FromResult(groups);
}

internal sealed class InMemorySecretStore : ISecretStore
{
    private readonly Dictionary<string, byte[]> _data = new(StringComparer.OrdinalIgnoreCase);

    public byte[]? Get(string name) => _data.GetValueOrDefault(name);

    public void Set(string name, byte[] value) => _data[name] = value;

    public bool Remove(string name) => _data.Remove(name);
}

internal sealed class FakeSqlProbe : ISqlReadinessProbe
{
    public bool Healthy { get; set; } = true;

    public Task CheckAsync(CancellationToken cancellationToken) =>
        Healthy ? Task.CompletedTask : throw new InvalidOperationException("sql-down");
}

internal sealed class MutableTimeProvider(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;

    public override DateTimeOffset GetUtcNow() => Now;
}
