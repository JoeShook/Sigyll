#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Sigyll.ServiceDefaults;

/// <summary>
/// Browser-facing response headers for the Blazor apps: no framing, no MIME sniffing, no referrer
/// leaking off-site, no camera/microphone/location, and a content security policy that only runs
/// the app's own scripts.
/// </summary>
/// <remarks>
/// The content security policy is report-only until <c>SecurityHeaders:EnforceContentSecurityPolicy</c>
/// is true. Either way, violations are posted to <see cref="CspReportPath"/> and logged as warnings.
/// </remarks>
public static class SecurityHeaders
{
    public const string CspReportPath = "/csp-report";

    // Blazor and Fluent UI need inline styles (style attributes and the reconnect dialog), not inline scripts.
    private static string ContentSecurityPolicy(IEnumerable<string> formTargets) =>
        "default-src 'self'; " +
        "script-src 'self'; " +
        "style-src 'self' 'unsafe-inline'; " +
        "img-src 'self' data: blob:; " +
        "font-src 'self' data:; " +
        "connect-src 'self'; " +
        "object-src 'none'; " +
        "base-uri 'self'; " +
        // A browser holds a form's redirects to this list too, not only where the form itself posts.
        $"form-action {string.Join(' ', formTargets.Prepend("'self'"))}; " +
        "frame-ancestors 'none'; " +
        "report-uri " + CspReportPath;

    private static readonly object FormTargetKey = new();

    /// <summary>
    /// Lets the form on this one page end up at <paramref name="target"/>, which the caller has checked: an app's own
    /// address, on this computer (<c>http://127.0.0.1:53124</c>) or by a scheme of its own (<c>sigyll-status:</c>).
    /// </summary>
    public static void AllowFormTarget(HttpContext context, Uri target) =>
        context.Items[FormTargetKey] = target.Scheme is "http" or "https" ? target.GetLeftPart(UriPartial.Authority) : $"{target.Scheme}:";

    private const int MaxReportBytes = 16 * 1024;

    /// <param name="formTargets">
    /// Origins other than the app's own that one of its forms may end up at, such as a sign-in provider the
    /// sign-in and sign-out buttons redirect to. Each is a scheme and host, with a port when it has one.
    /// </param>
    public static WebApplication UseSecurityHeaders(this WebApplication app, params IEnumerable<string> formTargets)
    {
        // Checked once, here, so an address that is not https stops the app as it starts.
        var fixedTargets = formTargets.Select(Origin).ToArray();
        return app.UseSecurityHeaders(() => fixedTargets);
    }

    /// <param name="formTargets">
    /// As the other overload's, for a list that can change while the app runs: asked on each response. The policy
    /// is put together again only when the list is a different one from last time.
    /// </param>
    public static WebApplication UseSecurityHeaders(this WebApplication app, Func<IEnumerable<string>> formTargets)
    {
        var enforce = app.Configuration.GetValue("SecurityHeaders:EnforceContentSecurityPolicy", false);
        var cspHeader = enforce ? "Content-Security-Policy" : "Content-Security-Policy-Report-Only";
        Tuple<IEnumerable<string>, string>? last = null;
        string Policy()
        {
            var targets = formTargets();
            if (last is { } built && ReferenceEquals(built.Item1, targets))
                return built.Item2;
            var policy = ContentSecurityPolicy(targets.Select(Origin).Distinct(StringComparer.OrdinalIgnoreCase));
            last = Tuple.Create(targets, policy);
            return policy;
        }
        // Once now, so a list that is wrong from the start stops the app as it starts.
        Policy();

        app.Use(async (context, next) =>
        {
            context.Response.OnStarting(() =>
            {
                var headers = context.Response.Headers;
                headers.XContentTypeOptions = "nosniff";
                headers.XFrameOptions = "DENY";
                headers["Referrer-Policy"] = "same-origin";
                headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()";
                headers["Cross-Origin-Opener-Policy"] = "same-origin";
                headers[cspHeader] = context.Items[FormTargetKey] is string own
                    ? ContentSecurityPolicy(formTargets().Select(Origin).Append(own))
                    : Policy();
                return Task.CompletedTask;
            });
            await next();
        });

        // Browsers post reports anonymously; anything that isn't a CSP report is refused, and a report is
        // logged no longer than MaxReportBytes.
        app.MapPost(CspReportPath, async (HttpRequest request, ILoggerFactory loggers) =>
        {
            var contentType = request.ContentType ?? "";
            if (!contentType.StartsWith("application/csp-report", StringComparison.OrdinalIgnoreCase)
                && !contentType.StartsWith("application/reports+json", StringComparison.OrdinalIgnoreCase))
                return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);

            using var reader = new StreamReader(request.Body);
            var buffer = new char[MaxReportBytes];
            var length = await reader.ReadBlockAsync(buffer, 0, buffer.Length);
            loggers.CreateLogger("Sigyll.ContentSecurityPolicy")
                .LogWarning("Content security policy violation: {Report}", new string(buffer, 0, length));
            return Results.NoContent();
        }).AllowAnonymous().DisableAntiforgery();

        return app;
    }

    /// <summary>The origin of an address, as a policy source. Anything else is refused, so nothing odd reaches the header.</summary>
    private static string Origin(string address) =>
        Uri.TryCreate(address, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps
            ? uri.GetLeftPart(UriPartial.Authority)
            : throw new InvalidOperationException($"'{address}' is not an https address a form may go to.");
}
