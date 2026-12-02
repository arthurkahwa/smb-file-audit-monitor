using System.Text;
using SmbFileAuditMonitor.Shared.Secrets;

namespace SmbFileAuditMonitor.WebApp.Security;

/// <summary>
/// Nur lesender Secret-Store über <see cref="IConfiguration"/> (Abschnitt <c>Secrets</c>) für den Mac:
/// <c>dotnet user-secrets</c> oder Umgebungsvariablen, nie <c>appsettings*.json</c>. Auf Windows kommt der DPAPI-Store zum Einsatz.
/// </summary>
public sealed class ConfigurationSecretStore(IConfiguration configuration) : ISecretStore
{
    /// <inheritdoc />
    public byte[]? Get(string name) =>
        configuration[$"Secrets:{name}"] is { Length: > 0 } value ? Encoding.UTF8.GetBytes(value) : null;

    /// <inheritdoc />
    public void Set(string name, byte[] value) => throw new NotSupportedException("Der Konfigurations-Store ist schreibgeschützt.");

    /// <inheritdoc />
    public bool Remove(string name) => throw new NotSupportedException("Der Konfigurations-Store ist schreibgeschützt.");
}
