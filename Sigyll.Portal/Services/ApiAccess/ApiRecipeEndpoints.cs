#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net.Mime;

namespace Sigyll.Portal.Services.ApiAccess;

/// <summary>
/// Recipes in the certificate API (<c>/api/v1/recipes</c>): what the client may run, and running one. A run is
/// answered with a zip: one P12 for each certificate and a <c>manifest.json</c> that describes them all.
/// </summary>
public static class ApiRecipeEndpoints
{
    /// <summary>The run's number, also in the manifest.</summary>
    public const string RunIdHeader = "Recipe-Run-Id";

    /// <summary><c>true</c> when every certificate was made as the recipe describes it; the manifest says which were not.</summary>
    public const string CompleteHeader = "Recipe-Complete";

    public static void MapApiRecipes(this RouteGroupBuilder api)
    {
        api.MapGet("/recipes", async (HttpContext http, ApiRecipeService recipes, ApiIssuanceService issuance, CancellationToken ct) =>
            Results.Ok(new
            {
                recipes = await recipes.DescribeAsync(ApiCertificateEndpoints.ClientId(http), ct),
                limits = (await issuance.LimitsAsync(ApiCertificateEndpoints.ClientId(http), ct))?.ToJson(),
            }));

        api.MapPost("/recipes/run", async (HttpContext http, ApiRecipeService recipes, CancellationToken ct) =>
        {
            var order = await ApiCertificateEndpoints.ReadAsync<RecipeRunOrder>(http, required: true, ct);
            string? key = null;
            if (http.Request.Headers.TryGetValue(ApiCertificateEndpoints.IdempotencyKeyHeader, out var sent))
                key = sent.Count == 1 ? sent[0] ?? "" : "";

            var outcome = await recipes.RunAsync(ApiCertificateEndpoints.ClientId(http), order!, key, ct);
            // The answer carries private keys; nothing between the portal and the client should keep it.
            http.Response.Headers.CacheControl = "no-store";
            http.Response.Headers[RunIdHeader] = outcome.Manifest.RunId;
            http.Response.Headers[CompleteHeader] = outcome.Manifest.Complete ? "true" : "false";
            return Results.File(outcome.Zip, MediaTypeNames.Application.Zip, outcome.FileName);
        });
    }
}
