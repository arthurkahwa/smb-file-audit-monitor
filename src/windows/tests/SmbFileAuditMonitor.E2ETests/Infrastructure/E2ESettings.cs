namespace SmbFileAuditMonitor.E2ETests.Infrastructure;

/// <summary>
/// Umgebungsvariablen der E2E- und Lasttests. Ohne <c>E2E_BASE_URL</c> startet die Suite die WebApp selbst (lokal/CI);
/// mit <c>E2E_BASE_URL</c> prüft sie eine bereitgestellte Instanz. Zugangsdaten nur aus der Umgebung, nie im Code.
/// </summary>
internal static class E2ESettings
{
    /// <summary>Basis-URL einer bereitgestellten Instanz (z. B. https://webserver/); leer = lokale Instanz.</summary>
    public static Uri? BaseUrl => Environment.GetEnvironmentVariable("E2E_BASE_URL") is { Length: > 0 } url ? new Uri(url.TrimEnd('/') + "/") : null;

    /// <summary>Anmeldename für die entfernte Instanz (Mitglied der Admin-Gruppe).</summary>
    public static string? User => Environment.GetEnvironmentVariable("E2E_USER");

    /// <summary>Passwort für die entfernte Instanz.</summary>
    public static string? Password => Environment.GetEnvironmentVariable("E2E_PASSWORD");

    /// <summary>
    /// Browser-Anmeldung an der entfernten Instanz: <c>windows</c> (Standard; Negotiate/NTLM mit <see cref="User"/>)
    /// oder <c>jwt</c> (Bearer-Token aus <c>/api/auth/login</c>, wie iPad/Mac).
    /// </summary>
    public static string RemoteAuth => Environment.GetEnvironmentVariable("E2E_AUTH") is { Length: > 0 } a ? a.ToLowerInvariant() : "windows";

    /// <summary>Zertifikatsfehler der entfernten Instanz ignorieren (nur Lab mit eigener CA).</summary>
    public static bool IgnoreHttpsErrors => string.Equals(Environment.GetEnvironmentVariable("E2E_IGNORE_HTTPS_ERRORS"), "true", StringComparison.OrdinalIgnoreCase);

    /// <summary>Hostname-Zuordnung <c>host=ip[,host=ip]</c>, wenn der Testrechner den Namen der Instanz nicht auflöst.</summary>
    public static string? HostMap => Environment.GetEnvironmentVariable("E2E_HOST_MAP");

    /// <summary>Browser samt Systembibliotheken installieren (CI-Container, root).</summary>
    public static bool InstallDeps => string.Equals(Environment.GetEnvironmentVariable("E2E_INSTALL_DEPS"), "true", StringComparison.OrdinalIgnoreCase);

    /// <summary>Optional: Ordner auf der überwachten Freigabe (eingehängt oder UNC), um im Fernmodus Live-Ereignisse auszulösen.</summary>
    public static string? ShareDirectory => Environment.GetEnvironmentVariable("E2E_SHARE_DIR");

    /// <summary>Ablage für Screenshots und axe-Berichte.</summary>
    public static string ArtifactDirectory =>
        Environment.GetEnvironmentVariable("E2E_ARTIFACTS") is { Length: > 0 } dir ? dir : Path.Combine(AppContext.BaseDirectory, "e2e-artifacts");
}
