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
            TypedResults.Ok(new ApiRecipesAnswer(
                await recipes.DescribeAsync(ApiCertificateEndpoints.ClientId(http), ct),
                (await issuance.LimitsAsync(ApiCertificateEndpoints.ClientId(http), ct))?.ToJson())))
            .WithName("listRecipes").WithTags(RecipesTag)
            .WithSummary("The recipes the app may run")
            .WithDescription(
                "Every recipe the app has been granted, in each trust domain: what a run takes, and every certificate " +
                "it makes, including the ones that are wrong on purpose. `version` and each entry's `fingerprint` " +
                "say whether a set made earlier is still what a run would make now.")
            .Refuses(502);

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
        })
            .WithName("runRecipe").WithTags(RecipesTag)
            .WithSummary("Run a recipe")
            .WithDescription(
                "Makes every certificate of a recipe for the names sent, or only those `entryIds` names, and answers " +
                "with them in one zip. A run counts as one request against the app's limits. A run in which some certificates could not be " +
                "made still answers 200: `Recipe-Complete` is then `false` and the manifest says which.")
            .Accepts<RecipeRunOrder>(MediaTypeNames.Application.Json)
            .Produces(StatusCodes.Status200OK, contentType: MediaTypeNames.Application.Zip)
            .Refuses(400, 409, 422, 502);
    }

    private const string RecipesTag = "Recipes";
}
