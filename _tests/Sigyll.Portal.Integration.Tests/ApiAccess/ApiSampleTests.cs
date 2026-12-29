#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Sigyll.Portal.ApiSample;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.ApiAccess;

namespace Sigyll.Portal.Integration.Tests.ApiAccess;

/// <summary>
/// The sample client in <c>samples/Sigyll.Portal.ApiSample</c>, run against a portal: the code the docs point an
/// app's developer at gets a token and makes every call the API has. It shares nothing with the portal, so when
/// it stops working the contract has changed.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class ApiSampleTests(PortalApp app)
{
    private const string Software = FakeIssuingCa.SoftwareTrust;
    private const string Client = FakeIssuingCa.ClientProfile;
    private const string SoftwareId = FakeIssuingCa.SoftwareTrustId;
    private const string ClientProfileId = FakeIssuingCa.ClientProfileId;
    private const string Name = "https://fhir.example.test/sample/1";

    private static async Task<PortalApiClient> SampleAsync(ApiIssuanceHost host, ECDsa key, params (string, string)[] grants)
    {
        var (client, _) = await host.RegisterAsync(key, grants);
        // No key ID is given: the sample works it out from the key, as the portal did when the key was registered.
        return new PortalApiClient(host.Plain(), new Uri("https://localhost/"), client.ClientId, key);
    }

    [Fact]
    public async Task TheSample_GetsAToken_AndOrdersListsRenewsAndRevokesACertificate()
    {
        await using var host = new ApiIssuanceHost(app);
        using var appKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var sample = await SampleAsync(host, appKey, (SoftwareId, ClientProfileId));

        var profiles = await sample.ProfilesAsync();
        // An app finds what it wants by name once, and from then on keeps and sends the ids.
        var offered = profiles.GetProperty("profiles").EnumerateArray()
            .Single(p => p.GetProperty("trustDomain").GetString() == Software && p.GetProperty("profile").GetString() == Client);

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var order = new
        {
            trustDomainId = offered.GetProperty("trustDomainId").GetString(), profileId = offered.GetProperty("profileId").GetString(),
            subjectAltNames = new[] { new { type = "uri", value = Name } },
            csr = Csr.For(key, Name),
        };
        var issued = await sample.OrderAsync(order, idempotencyKey: "sample-order-1");
        var serial = issued.GetProperty("serialNumber").GetString()!;
        using (var certificate = X509Certificate2.CreateFromPem(issued.GetProperty("certificate").GetString()))
        {
            // The certificate is for the key the sample made and kept.
            certificate.GetECDsaPublicKey()!.ExportSubjectPublicKeyInfo().ShouldBe(key.ExportSubjectPublicKeyInfo());
        }

        // The same order again under the same key is the same certificate, not a second one.
        (await sample.OrderAsync(order, idempotencyKey: "sample-order-1")).GetProperty("serialNumber").GetString().ShouldBe(serial);

        var page = await sample.CertificatesAsync(status: "issued", limit: 10);
        page.GetProperty("certificates").EnumerateArray().Select(c => c.GetProperty("serialNumber").GetString()).ShouldBe([serial]);
        (await sample.CertificateAsync(serial)).GetProperty("chain").GetString().ShouldNotBeNullOrEmpty();

        using var nextKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var renewed = await sample.RenewAsync(serial, new { csr = Csr.For(nextKey, Name), revokeReplaced = true }, "sample-renew-1");
        renewed.GetProperty("replaces").GetString().ShouldBe(serial);
        (await sample.CertificateAsync(serial)).GetProperty("status").GetString().ShouldBe("revoked");

        var revoked = await sample.RevokeAsync(renewed.GetProperty("serialNumber").GetString()!, "keyCompromise");
        revoked.GetProperty("status").GetString().ShouldBe("revoked");
        revoked.GetProperty("revocationReason").GetString().ShouldBe("keyCompromise");
    }

    [Fact]
    public async Task TheSample_RunsARecipe_AndReadsTheZip()
    {
        await using var host = new ApiIssuanceHost(app);
        await host.CaOffersRecipesAsync(SoftwareId, FakeIssuingCa.TestSetId);
        using var appKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (client, _) = await host.RegisterAsync(appKey);
        await host.WithAsync<ApiClientService>(s => s.GrantRecipeAsync(ApiIssuanceHost.Staff, client.Id, SoftwareId, FakeIssuingCa.TestSetId));
        using var sample = new PortalApiClient(host.Plain(), new Uri("https://localhost/"), client.ClientId, appKey);

        var recipes = await sample.RecipesAsync();
        var recipe = recipes.GetProperty("recipes").EnumerateArray().Single(r => r.GetProperty("recipe").GetString() == FakeIssuingCa.TestSet);

        var run = await sample.RunRecipeAsync(new
        {
            trustDomainId = recipe.GetProperty("trustDomainId").GetString(), recipeId = recipe.GetProperty("recipeId").GetString(),
            p12Password = "a-password-the-app-chose",
            subjectAltNames = new[] { new { type = "uri", value = Name } },
        }, idempotencyKey: "sample-run-1");

        run.RunId.ShouldNotBeNullOrEmpty();
        using var zip = new ZipArchive(new MemoryStream(run.Zip));
        zip.GetEntry("manifest.json").ShouldNotBeNull();
        zip.Entries.ShouldContain(e => e.Name.EndsWith(".p12", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ARefusal_ReachesTheSamplesCaller_WithItsCode()
    {
        await using var host = new ApiIssuanceHost(app);
        using var appKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var sample = await SampleAsync(host, appKey);

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var refused = await Should.ThrowAsync<PortalApiException>(() => sample.OrderAsync(new
        {
            trustDomainId = SoftwareId, profileId = ClientProfileId,
            subjectAltNames = new[] { new { type = "uri", value = Name } },
            csr = Csr.For(key, Name),
        }));
        refused.Status.ShouldBe(403);
        refused.Code.ShouldBe("not-granted");

        (await Should.ThrowAsync<PortalApiException>(() => sample.CertificateAsync("00FF"))).Code.ShouldBe("not-found");
    }

    [Fact]
    public async Task AKeyThePortalDoesNotHave_GetsNoToken()
    {
        await using var host = new ApiIssuanceHost(app);
        using var appKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (client, _) = await host.RegisterAsync(appKey);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var sample = new PortalApiClient(host.Plain(), new Uri("https://localhost/"), client.ClientId, other);

        var refused = await Should.ThrowAsync<PortalApiException>(() => sample.ProfilesAsync());
        refused.Code.ShouldBe("invalid_client");
    }
}
