using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;

namespace SmbFileAuditMonitor.WebApp.Auth;

/// <summary>
/// Bildet die Gruppen-SIDs einer Windows-Anmeldung (Negotiate) auf die App-Rollen ab. Verglichen wird nur gegen
/// die im AD eindeutig aufgelösten Gruppen-SIDs; Namens-Claims werden nie als Berechtigung gewertet. Idempotent.
/// JWT-Prinzipale tragen keine Gruppen-SIDs und lösen keine LDAP-Abfrage aus.
/// </summary>
public sealed class RoleClaimsTransformation(IRoleGroupDirectory directory) : IClaimsTransformation
{
    /// <inheritdoc />
    public async Task<ClaimsPrincipal> TransformAsync(ClaimsPrincipal principal)
    {
        ArgumentNullException.ThrowIfNull(principal);
        var sids = principal.FindAll(ClaimTypes.GroupSid).Select(c => c.Value).ToList();
        if (sids.Count == 0)
        {
            return principal;
        }

        var resolved = await directory.ResolveAsync(CancellationToken.None).ConfigureAwait(false);
        var add = RoleGroupMatcher.RolesFromSids(sids, resolved)
            .Where(r => !principal.IsInRole(r))
            .Select(r => new Claim(ClaimTypes.Role, r))
            .ToList();
        if (add.Count > 0)
        {
            principal.AddIdentity(new ClaimsIdentity(add, "RoleMapping", null, ClaimTypes.Role));
        }

        return principal;
    }
}
