#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json.Nodes;
using Microsoft.Extensions.Options;

namespace Sigyll.Portal.Services.Acme;

/// <summary>
/// The ACME server's HTTP surface (RFC 8555) under <c>/acme</c>. Nothing here uses the portal's sign-in: a request
/// is authenticated by its JWS alone. While <c>Acme:Enabled</c> is false every path answers 404.
/// </summary>
public static class AcmeEndpoints
{
    public const string JoseContentType = "application/jose+json";

    public static IServiceCollection AddAcmeServer(this IServiceCollection services, IConfiguration configuration)
    {
        services.Configure<AcmeOptions>(configuration.GetSection(AcmeOptions.Section));
        services.AddScoped<AcmeNonceService>();
        services.AddScoped<AcmeRequestAuthenticator>();
        services.AddScoped<AcmeExternalAccountService>();
        services.AddScoped<AcmeHttp01Validator>();
        services.AddScoped<AcmeService>();
        services.AddHttpClient(AcmeHttp01Validator.ClientName)
            .ConfigurePrimaryHttpMessageHandler(sp =>
                AcmeHttp01Validator.CreateHandler(sp.GetRequiredService<IOptionsMonitor<AcmeOptions>>().CurrentValue.Http01));
        return services;
    }

    public static IEndpointRouteBuilder MapAcmeServer(this WebApplication app)
    {
        WarnAboutSettings(app);

        var acme = app.MapGroup(AcmeUrls.PathPrefix)
            .AllowAnonymous()
            .DisableAntiforgery()
            .AddEndpointFilter(AcmeFilterAsync);

        acme.MapGet("/directory", (HttpContext http, IOptionsMonitor<AcmeOptions> options) =>
        {
            var urls = Urls(http, options.CurrentValue);
            return Json(StatusCodes.Status200OK, new JsonObject
            {
                ["newNonce"] = urls.NewNonce,
                ["newAccount"] = urls.NewAccount,
                ["newOrder"] = urls.NewOrder,
                ["meta"] = new JsonObject
                {
                    ["externalAccountRequired"] = options.CurrentValue.RequireExternalAccountBinding,
                },
            });
        });

        // The filter has already put a fresh nonce on the response.
        acme.MapMethods("/new-nonce", [HttpMethods.Head], () => Results.Ok());
        acme.MapGet("/new-nonce", () => Results.NoContent());

        acme.MapPost("/new-account", (HttpContext http, AcmeService service) =>
            RunAsync(http, AcmeKeyReference.Jwk, (request, urls) => service.NewAccountAsync(request, urls, http.RequestAborted)));
        acme.MapPost("/acct/{id:guid}", (Guid id, HttpContext http, AcmeService service) =>
            RunAsync(http, AcmeKeyReference.Kid, (request, urls) => service.AccountAsync(request, id, urls, http.RequestAborted)));
        acme.MapPost("/acct/{id:guid}/orders", (Guid id, HttpContext http, AcmeService service) =>
            RunAsync(http, AcmeKeyReference.Kid, (request, urls) => service.AccountOrdersAsync(request, id, urls, http.RequestAborted)));
        acme.MapPost("/new-order", (HttpContext http, AcmeService service) =>
            RunAsync(http, AcmeKeyReference.Kid, (request, urls) => service.NewOrderAsync(request, urls, http.RequestAborted)));
        acme.MapPost("/order/{id:guid}", (Guid id, HttpContext http, AcmeService service) =>
            RunAsync(http, AcmeKeyReference.Kid, (request, urls) => service.OrderAsync(request, id, urls, http.RequestAborted)));
        acme.MapPost("/order/{id:guid}/finalize", (Guid id, HttpContext http, AcmeService service) =>
            RunAsync(http, AcmeKeyReference.Kid, (request, urls) => service.FinalizeAsync(request, id, urls, http.RequestAborted)));
        acme.MapPost("/authz/{id:guid}", (Guid id, HttpContext http, AcmeService service) =>
            RunAsync(http, AcmeKeyReference.Kid, (request, urls) => service.AuthorizationAsync(request, id, urls, http.RequestAborted)));
        acme.MapPost("/chall/{id:guid}", (Guid id, HttpContext http, AcmeService service) =>
            RunAsync(http, AcmeKeyReference.Kid, (request, urls) => service.ChallengeAsync(request, id, urls, http.RequestAborted)));
        acme.MapPost("/cert/{id:guid}", (Guid id, HttpContext http, AcmeService service) =>
            RunAsync(http, AcmeKeyReference.Kid, (request, _) => service.CertificateAsync(request, id, http.RequestAborted)));

        return app;
    }

    // Settings that are right for a test and wrong for a deployment are said out loud at start-up.
    private static void WarnAboutSettings(WebApplication app)
    {
        var options = app.Services.GetRequiredService<IOptions<AcmeOptions>>().Value;
        if (!options.Enabled)
            return;
        if (string.IsNullOrWhiteSpace(options.BaseUrl) && PublicAddress.Configured(app.Configuration) is null)
            app.Logger.LogWarning("ACME is on without the portal's public address: its URLs follow each request's scheme "
                + "and host. Set {Setting}.", PublicAddress.Setting);
        if (!options.RequireExternalAccountBinding)
            app.Logger.LogWarning("ACME accepts new accounts without an external account binding "
                + "(Acme:RequireExternalAccountBinding is false). Anyone who can reach the portal can create one.");
        if (options.Http01.AllowPrivateAddresses)
            app.Logger.LogWarning("ACME http-01 validation may connect to loopback and private addresses "
                + "(Acme:Http01:AllowPrivateAddresses is true). Use this for tests and development only.");
    }

    /// <summary>
    /// Runs around every ACME endpoint: answers 404 while the server is off; puts a fresh <c>Replay-Nonce</c>, the
    /// directory link and <c>Cache-Control: no-store</c> on the response; and turns an
    /// <see cref="AcmeProblemException"/> into its problem document.
    /// </summary>
    private static async ValueTask<object?> AcmeFilterAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var http = context.HttpContext;
        var options = http.RequestServices.GetRequiredService<IOptionsMonitor<AcmeOptions>>().CurrentValue;
        if (!options.Enabled)
            return Results.NotFound();

        var headers = http.Response.Headers;
        headers["Replay-Nonce"] = await http.RequestServices.GetRequiredService<AcmeNonceService>().IssueAsync(http.RequestAborted);
        headers.CacheControl = "no-store";
        headers.Append("Link", $"<{Urls(http, options).Directory}>;rel=\"index\"");

        try
        {
            return await next(context);
        }
        catch (AcmeProblemException problem)
        {
            foreach (var (name, value) in problem.Headers)
                headers[name] = value;
            return Results.Text(problem.ToJson().ToJsonString(), AcmeProblem.ContentType, statusCode: problem.Status);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            http.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(AcmeEndpoints))
                .LogError(ex, "ACME request {Path} failed", http.Request.Path);
            return Results.Text(
                AcmeProblem.Json("serverInternal", "The server could not process the request.", 500).ToJsonString(),
                AcmeProblem.ContentType, statusCode: StatusCodes.Status500InternalServerError);
        }
    }

    private static async Task<IResult> RunAsync(
        HttpContext http, AcmeKeyReference keyReference, Func<AcmeRequest, AcmeUrls, Task<AcmeResponse>> operation)
    {
        var options = http.RequestServices.GetRequiredService<IOptionsMonitor<AcmeOptions>>().CurrentValue;
        var urls = Urls(http, options);

        // RFC 8555 section 6.2: requests are JWS objects sent as application/jose+json.
        var contentType = http.Request.ContentType ?? "";
        if (!contentType.Split(';')[0].Trim().Equals(JoseContentType, StringComparison.OrdinalIgnoreCase))
            throw new AcmeProblemException("malformed", $"Requests must be sent as {JoseContentType}.",
                StatusCodes.Status415UnsupportedMediaType);

        var body = await ReadBodyAsync(http, Math.Max(1024, options.MaxRequestBytes));
        var requestUrl = Origin(http, options) + http.Request.Path;
        var request = await http.RequestServices.GetRequiredService<AcmeRequestAuthenticator>()
            .AuthenticateAsync(body, requestUrl, urls, keyReference, http.RequestAborted);

        var response = await operation(request, urls);
        if (response.Location is not null)
            http.Response.Headers.Location = response.Location;
        if (response.Up is not null)
            http.Response.Headers.Append("Link", $"<{response.Up}>;rel=\"up\"");
        return response.Text is not null
            ? Results.Text(response.Text, response.ContentType, statusCode: response.Status)
            : Json(response.Status, response.Body ?? new JsonObject());
    }

    private static async Task<byte[]> ReadBodyAsync(HttpContext http, int maxBytes)
    {
        if (http.Request.ContentLength > maxBytes)
            throw TooLarge();
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        int read;
        while ((read = await http.Request.Body.ReadAsync(chunk, http.RequestAborted)) > 0)
        {
            if (buffer.Length + read > maxBytes)
                throw TooLarge();
            buffer.Write(chunk, 0, read);
        }
        return buffer.ToArray();

        AcmeProblemException TooLarge() => new("malformed", $"The request is larger than {maxBytes} bytes.",
            StatusCodes.Status413PayloadTooLarge);
    }

    private static IResult Json(int status, JsonNode body) =>
        Results.Text(body.ToJsonString(), "application/json", statusCode: status);

    private static AcmeUrls Urls(HttpContext http, AcmeOptions options) => new(Origin(http, options));

    // Acme:BaseUrl, or else the portal's public address; the request's own only when neither is configured.
    private static string Origin(HttpContext http, AcmeOptions options) =>
        !string.IsNullOrWhiteSpace(options.BaseUrl) ? options.BaseUrl.TrimEnd('/')
        : PublicAddress.Configured(http.RequestServices.GetRequiredService<IConfiguration>()) is { } address ? address.AbsoluteUri.TrimEnd('/')
        : $"{http.Request.Scheme}://{http.Request.Host}{http.Request.PathBase}";
}
