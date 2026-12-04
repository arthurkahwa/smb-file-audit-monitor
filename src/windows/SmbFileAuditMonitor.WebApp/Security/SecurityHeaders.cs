using System.Security.Cryptography;

namespace SmbFileAuditMonitor.WebApp.Security;

/// <summary>
/// Sicherheits-Header (Spec 9.5, Issue #62): Content-Security-Policy mit Nonce je Anfrage (kein <c>unsafe-inline</c> bei Skripten),
/// dazu <c>nosniff</c>, <c>X-Frame-Options</c>, <c>Referrer-Policy</c> und <c>Permissions-Policy</c>. Skripte dürfen nur von
/// der eigenen Origin und den beiden CDNs (cdnjs, jsDelivr; jeweils mit SRI) kommen. Styles erlauben Inline-Attribute
/// (<c>style="…"</c> in den Seiten); das ist bei Styles ohne Skriptausführung vertretbar.
/// </summary>
public static class SecurityHeaders
{
    /// <summary>Schlüssel in <c>HttpContext.Items</c>, unter dem das Nonce für die Razor-Seiten liegt.</summary>
    public const string NonceItemKey = "CspNonce";

    /// <summary>Baut die Richtlinie für ein Nonce.</summary>
    public static string BuildCsp(string nonce) =>
        "default-src 'self'; "
        + $"script-src 'self' 'nonce-{nonce}' https://cdnjs.cloudflare.com https://cdn.jsdelivr.net; "
        + "style-src 'self' 'unsafe-inline'; "
        + "img-src 'self' data:; "
        + "font-src 'self'; "
        + "connect-src 'self'; "
        + "object-src 'none'; "
        + "base-uri 'self'; "
        + "form-action 'self'; "
        + "frame-ancestors 'none'";

    /// <summary>Setzt alle Header je Anfrage.</summary>
    public static IApplicationBuilder UseSecurityHeaders(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.Use(async (ctx, next) =>
        {
            // Hex statt Base64: '+', '/' und '=' würden von Razor HTML-kodiert (z. B. "&#x2B;"), wodurch das
            // Nonce im Markup textuell vom Header abwiche. 128 Bit Zufall bleiben erhalten.
            var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            ctx.Items[NonceItemKey] = nonce;
            var headers = ctx.Response.Headers;
            headers.XContentTypeOptions = "nosniff";
            headers.XFrameOptions = "DENY";
            headers["Referrer-Policy"] = "no-referrer";
            headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()";
            headers.ContentSecurityPolicy = BuildCsp(nonce);
            await next().ConfigureAwait(false);
        });
    }
}
