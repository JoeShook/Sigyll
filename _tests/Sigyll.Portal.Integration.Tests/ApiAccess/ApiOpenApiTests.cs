#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Text.Json;
using Sigyll.Portal.Services.ApiAccess;

namespace Sigyll.Portal.Integration.Tests.ApiAccess;

/// <summary>
/// The OpenAPI document of the certificate API: the portal serves it to anyone, it describes every route an app
/// calls, and the copy in the docs folder is the one the portal serves.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class ApiOpenApiTests(PortalApp app)
{
    /// <summary>Set to 1 to write the document the portal serves over the copy in the docs folder.</summary>
    public const string WriteVariable = "SIGYLL_WRITE_OPENAPI";

    private static async Task<string> DocumentAsync(ApiIssuanceHost host)
    {
        using var http = host.Browser();
        using var reply = await http.GetAsync(ApiOpenApi.Path);
        var body = await reply.Content.ReadAsStringAsync();
        reply.StatusCode.ShouldBe(HttpStatusCode.OK, body);
        return body.ReplaceLineEndings("\n").TrimEnd() + "\n";
    }

    private static string CheckedInPath()
    {
        var folder = new DirectoryInfo(AppContext.BaseDirectory);
        while (folder is not null && !File.Exists(Path.Combine(folder.FullName, "Sigyll.slnx")))
            folder = folder.Parent;
        folder.ShouldNotBeNull("The repository's root was not found above the tests.");
        return Path.Combine(folder.FullName, "Sigyll", "docs", "portal-api", "openapi.json");
    }

    [Fact]
    public async Task TheCopyInTheDocs_IsTheDocumentThePortalServes()
    {
        await using var host = new ApiIssuanceHost(app);
        var served = await DocumentAsync(host);
        var path = CheckedInPath();

        // Nothing in it depends on where the portal was built: no line break from a comment's wrapping.
        served.ShouldNotContain("\\r");
        served.ShouldNotContain("\\n");

        if (Environment.GetEnvironmentVariable(WriteVariable) == "1")
        {
            await File.WriteAllTextAsync(path, served);
            return;
        }

        File.Exists(path).ShouldBeTrue($"There is no {path}. Run this test with {WriteVariable}=1 to write it.");
        var kept = (await File.ReadAllTextAsync(path)).ReplaceLineEndings("\n").TrimEnd() + "\n";
        kept.ShouldBe(served,
            $"The API's OpenAPI document changed. Run this test with {WriteVariable}=1 to write the new one to the docs " +
            "folder, and say what changed for apps in Sigyll/docs/portal-api/changelog.md.");
    }

    [Fact]
    public async Task TheDocument_DescribesEveryRouteAnAppCalls_AndNothingElse()
    {
        await using var host = new ApiIssuanceHost(app);
        var document = JsonDocument.Parse(await DocumentAsync(host)).RootElement;

        document.GetProperty("openapi").GetString()!.ShouldStartWith("3.1");
        var operations = new List<string>();
        foreach (var path in document.GetProperty("paths").EnumerateObject())
        {
            foreach (var operation in path.Value.EnumerateObject())
            {
                operations.Add($"{operation.Name.ToUpperInvariant()} {path.Name} {operation.Value.GetProperty("operationId").GetString()}");
                operation.Value.GetProperty("summary").GetString().ShouldNotBeNullOrWhiteSpace();
                operation.Value.GetProperty("description").GetString().ShouldNotBeNullOrWhiteSpace();
                // Every call carries a DPoP proof.
                operation.Value.GetProperty("parameters").EnumerateArray()
                    .ShouldContain(p => p.GetProperty("name").GetString() == "DPoP" && p.GetProperty("in").GetString() == "header");
                foreach (var response in operation.Value.GetProperty("responses").EnumerateObject())
                    response.Value.GetProperty("description").GetString().ShouldNotBeNullOrWhiteSpace($"{path.Name} {response.Name}");
                if (path.Name.StartsWith("/api/v1/", StringComparison.Ordinal))
                    operation.Value.GetProperty("security").GetArrayLength().ShouldBe(1, path.Name);
            }
        }

        operations.Order().ShouldBe(new[]
        {
            "GET /api/v1/certificates listCertificates",
            "GET /api/v1/certificates/{serial} getCertificate",
            "GET /api/v1/profiles listProfiles",
            "GET /api/v1/recipes listRecipes",
            "POST /api/v1/certificates orderCertificate",
            "POST /api/v1/certificates/{serial}/renew renewCertificate",
            "POST /api/v1/certificates/{serial}/revoke revokeCertificate",
            "POST /api/v1/recipes/run runRecipe",
            "POST /connect/token requestToken",
        }.Order());

        var schemas = document.GetProperty("components").GetProperty("schemas");
        foreach (var name in new[] { nameof(ApiProblem), nameof(RecipeManifest), nameof(ApiCertificateDetail), nameof(CertificateOrder) })
            schemas.TryGetProperty(name, out _).ShouldBeTrue(name);
        document.GetProperty("components").GetProperty("securitySchemes").TryGetProperty(ApiOpenApi.SecurityScheme, out _).ShouldBeTrue();
    }

    [Fact]
    public async Task EveryFieldOfAnAnswer_SaysWhatItIs_WhereItsNameDoesNot()
    {
        await using var host = new ApiIssuanceHost(app);
        var schemas = JsonDocument.Parse(await DocumentAsync(host)).RootElement.GetProperty("components").GetProperty("schemas");

        // The comments on the types reach the document: a field an app must understand is never bare.
        string Said(string schema, string property) =>
            schemas.GetProperty(schema).GetProperty("properties").GetProperty(property).TryGetProperty("description", out var d)
                ? d.GetString() ?? "" : "";
        Said(nameof(ApiProblem), "code").ShouldContain("idempotency-key-reused");
        Said(nameof(ApiCertificateDetail), "pkcs12").ShouldContain("not kept");
        Said(nameof(CertificateOrder), "csr").ShouldNotBeNullOrWhiteSpace();
        Said(nameof(CertificateRenewal), "revokeReplaced").ShouldNotBeNullOrWhiteSpace();
        Said(nameof(RecipeRunOrder), "p12Password").ShouldNotBeNullOrWhiteSpace();
    }
}
