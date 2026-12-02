namespace SmbFileAuditMonitor.Shared.Privacy;

/// <summary>Ausgang einer Identitätsauflösung.</summary>
public enum ResolutionStatus
{
    /// <summary>Identität gefunden.</summary>
    Resolved,

    /// <summary>Aufrufer ist kein SecurityAuditor.</summary>
    Denied,

    /// <summary>Unbekannte SubjectId.</summary>
    NotFound,

    /// <summary>Identität wurde bereits geschreddert.</summary>
    Erased,
}

/// <summary>Aufgelöste Klaridentität; nie in Logs schreiben.</summary>
public sealed record SubjectIdentityView(string? UserName, string? DisplayName, string? Sid);

/// <summary>Ergebnis der Auflösung.</summary>
public sealed record IdentityResolution(ResolutionStatus Status, SubjectIdentityView? Identity = null);

/// <summary>
/// Löst <c>SubjectId</c> → Identität auf (Spec 10.10): nur für SecurityAuditors, jede Auflösung und jede Abweisung
/// steht im <c>AppAuditLog</c>. Das Protokoll wird vor der Herausgabe geschrieben; scheitert es, gibt es keine Identität.
/// </summary>
public sealed class SubjectIdentityResolver(IDataSubjectAdminStore store, IAppAuditLog audit)
{
    private const string ResourceType = "Subject";

    /// <summary>Löst die Identität auf oder weist den Aufruf ab.</summary>
    public async Task<IdentityResolution> ResolveAsync(
        string actor, bool isSecurityAuditor, long subjectId, string? sourceIp, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);
        var id = subjectId.ToString(System.Globalization.CultureInfo.InvariantCulture);

        if (!isSecurityAuditor)
        {
            await audit.WriteAsync(
                new AppAuditEntry(actor, "IdentityResolutionDenied", ResourceType, id, "Rolle SecurityAuditor fehlt", "Denied", sourceIp),
                ct).ConfigureAwait(false);
            return new IdentityResolution(ResolutionStatus.Denied);
        }

        var subject = await store.GetAsync(subjectId, ct).ConfigureAwait(false);
        if (subject is null)
        {
            await audit.WriteAsync(
                new AppAuditEntry(actor, "IdentityResolved", ResourceType, id, "Subjekt unbekannt", "Failure", sourceIp),
                ct).ConfigureAwait(false);
            return new IdentityResolution(ResolutionStatus.NotFound);
        }

        var erased = subject.ErasedOn is not null;
        await audit.WriteAsync(
            new AppAuditEntry(actor, "IdentityResolved", ResourceType, id, erased ? "Identität bereits geschreddert" : null, "Success", sourceIp),
            ct).ConfigureAwait(false);
        return erased
            ? new IdentityResolution(ResolutionStatus.Erased)
            : new IdentityResolution(ResolutionStatus.Resolved, new SubjectIdentityView(subject.UserName, subject.DisplayName, subject.Sid));
    }
}
