#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.Acme;
using CertificateRequest = System.Security.Cryptography.X509Certificates.CertificateRequest;

namespace Sigyll.Portal.Integration.Tests.Acme;

/// <summary>
/// The portal with its ACME server on, over the shared test database. The CA's RA API and the web servers that
/// answer http-01 fetches are stand-ins held here, so a test can see what the portal asked of each.
/// </summary>
public sealed class AcmeHost : IAsyncDisposable
{
    public const string TrustDomain = "Test Trust";
    public const string ServerProfile = "TLS Server";
    public const string ClientProfile = "Client";

    public const string TrustDomainId = "td_test-trust";
    public const string ServerProfileId = "prof_tls-server";
    public const string ClientProfileId = "prof_client";

    private readonly WebApplicationFactory<Program> _factory;

    /// <summary>
    /// The portal, set to issue the server profile in the trust domain. <paramref name="configure"/> changes that;
    /// <paramref name="settings"/> are configuration entries as a deployment would give them, by their full names.
    /// </summary>
    public AcmeHost(PortalApp app, Action<AcmeOptions>? configure = null, params (string Name, string Value)[] settings)
    {
        _factory = app.Factory.WithWebHostBuilder(builder =>
        {
            foreach (var (name, value) in settings)
                builder.UseSetting(name, value);
            builder.ConfigureTestServices(services =>
            {
                services.Configure<AcmeOptions>(options =>
                {
                    options.Enabled = true;
                    options.TrustDomainId = TrustDomainId;
                    options.ProfileId = ServerProfileId;
                    configure?.Invoke(options);
                });
                services.AddHttpClient<CaApiClient>().ConfigurePrimaryHttpMessageHandler(() => Ca);
                services.AddHttpClient(AcmeHttp01Validator.ClientName).ConfigurePrimaryHttpMessageHandler(() => Web);
            });
        });
        _ = _factory.Server;
    }

    /// <summary>The CA changes its catalog, and the portal reads it again now, not when its copy runs out.</summary>
    public Task CaChangesAsync(Action<CatalogResponse> change) => WithServicesAsync(services =>
    {
        change(Ca.Catalog);
        services.GetRequiredService<CatalogService>().Invalidate();
        return Task.FromResult(true);
    });

    public FakeCa Ca { get; } = new();
    public FakeWeb Web { get; } = new();

    public HttpClient Http() => _factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        AllowAutoRedirect = false,
        HandleCookies = false,
    });

    public Task<TestAcmeClient> ClientAsync(AsymmetricAlgorithm? key = null) => TestAcmeClient.ConnectAsync(Http(), key);

    public async Task<T> WithServicesAsync<T>(Func<IServiceProvider, Task<T>> work)
    {
        using var scope = _factory.Services.CreateScope();
        return await work(scope.ServiceProvider);
    }

    public Task<T> WithDbAsync<T>(Func<PortalDbContext, Task<T>> work) =>
        WithServicesAsync(services => work(services.GetRequiredService<PortalDbContext>()));

    /// <summary>Someone signed in with <paramref name="roles"/>.</summary>
    public static ClaimsPrincipal Principal(string name, params string[] roles) => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.Name, name), .. roles.Select(r => new Claim(ClaimTypes.Role, r))], "test"));

    /// <summary>An external account credential for the portal account <paramref name="email"/>, created by RA staff.</summary>
    public Task<AcmeExternalAccountCredential> CreateCredentialAsync(
        string email, int? organizationId = null, TimeSpan? lifetime = null) => WithServicesAsync(async services =>
    {
        var userId = services.GetRequiredService<PortalDbContext>().Users.Single(u => u.Email == email).Id;
        return await services.GetRequiredService<AcmeExternalAccountService>()
            .CreateAsync(ApiAccess.ApiIssuanceHost.Staff, userId, organizationId, lifetime);
    });

    /// <summary>An organization with <paramref name="email"/> as a member.</summary>
    public Task<int> CreateOrganizationAsync(string name, string email, params string[] domains) => WithDbAsync(async db =>
    {
        var organization = new Organization { Name = name, Domains = [.. domains.Select(d => new OrganizationDomain { Domain = d })] };
        organization.Memberships.Add(new OrganizationMembership { UserId = db.Users.Single(u => u.Email == email).Id });
        db.Organizations.Add(organization);
        await db.SaveChangesAsync();
        return organization.Id;
    });

    public ValueTask DisposeAsync() => _factory.DisposeAsync();
}

/// <summary>One <see cref="AcmeHost"/> with default settings for a test class.</summary>
public sealed class AcmeHostFixture(PortalApp app) : IAsyncLifetime
{
    public AcmeHost Host { get; } = new(app);
    public Task InitializeAsync() => Task.CompletedTask;
    public async Task DisposeAsync() => await Host.DisposeAsync();
}

/// <summary>
/// Stands in for the CA's RA API: a catalog with one trust domain, a server profile that auto-issues and a client
/// profile that needs RA approval; and issuance from a CSR under a root and an intermediate made for the test run.
/// Like the CA, it refuses an order that does not say how it was asked for, who asked, and which exchange purposes
/// the subscriber is authorized for, or that carries an approval and not the subject approved; and it holds the
/// profile's flags, the names and the CSR's subject to <see cref="FakeNameRule"/>. It goes by the ids it is sent: a
/// request without them, or for a pair its catalog does not offer, is refused, whatever names it carries.
/// </summary>
public sealed class FakeCa : HttpMessageHandler
{
    /// <summary>What a request is refused with when its ids are missing or are not a pair on offer.</summary>
    public const string NotOffered = "No such profile in such a trust domain.";

    private readonly X509Certificate2 _intermediate;

    public FakeCa()
    {
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=Test Root", rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        Root = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));

        var intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var intermediateRequest = new CertificateRequest("CN=Test Issuing CA", intermediateKey, HashAlgorithmName.SHA256);
        intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        using var publicOnly = intermediateRequest.Create(Root, DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(2), RandomNumberGenerator.GetBytes(12));
        _intermediate = publicOnly.CopyWithPrivateKey(intermediateKey);
    }

    public X509Certificate2 Root { get; }
    public X509Certificate2 Intermediate => _intermediate;

    /// <summary>Every issuance request received, oldest first.</summary>
    public ConcurrentQueue<IssuanceApiRequest> Requests { get; } = new();

    /// <summary>What the CA offers now. A test may change it, or put another in its place.</summary>
    public CatalogResponse Catalog { get; set; } = new()
    {
        TrustDomains =
        [
            new CatalogTrustDomain
            {
                Id = AcmeHost.TrustDomainId, Name = AcmeHost.TrustDomain, Enabled = true,
                ProfileIds = [AcmeHost.ServerProfileId, AcmeHost.ClientProfileId],
            },
        ],
        Profiles =
        [
            new CatalogProfile { Id = AcmeHost.ServerProfileId, Name = AcmeHost.ServerProfile, CertificateType = "EndEntityServer", AllowAutoIssue = true },
            new CatalogProfile { Id = AcmeHost.ClientProfileId, Name = AcmeHost.ClientProfile, CertificateType = "EndEntityClient", RequiresRaApproval = true },
        ],
    };

    /// <summary>When set, issuance is refused with this reason.</summary>
    public string? RefuseWith { get; set; }

    /// <summary>With <see cref="RefuseWith"/>: the kind of refusal the CA says it is.</summary>
    public string? RefusalKind { get; set; }

    /// <summary>When set, the CA cannot be reached for an issuance.</summary>
    public bool Unreachable { get; set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        switch (request.RequestUri!.AbsolutePath)
        {
            case "/api/ra/catalog":
                return Json(HttpStatusCode.OK, Catalog);

            case "/api/ra/issue":
                var issue = (await request.Content!.ReadFromJsonAsync<IssuanceApiRequest>(ct))!;
                Requests.Enqueue(issue);
                if (Unreachable)
                    throw new HttpRequestException("No route to ca.internal.example:8443");
                if (RefuseWith is not null)
                    return Json(HttpStatusCode.BadRequest, IssuanceApiResult.Failure(RefuseWith, RefusalKind));
                if (Catalog.FindById(issue.TrustDomainId, issue.ProfileId) is not var (_, profile))
                    return Json(HttpStatusCode.BadRequest, IssuanceApiResult.Failure(NotOffered));
                if (issue.Route is not (IssuanceApiRoutes.Request or IssuanceApiRoutes.Acme))
                    return Json(HttpStatusCode.BadRequest, IssuanceApiResult.Failure("The request does not say how the certificate was asked for."));
                if (issue.AuthorizedExchangePurposes is null)
                    return Json(HttpStatusCode.BadRequest, IssuanceApiResult.Failure("The request does not say which exchange purposes the subscriber is authorized for."));
                if (!string.IsNullOrWhiteSpace(issue.RaApprovalRef) && issue.ApprovedSubject is null)
                    return Json(HttpStatusCode.BadRequest, IssuanceApiResult.Failure("The request carries an RA approval and does not say which subject was approved."));
                if (issue.Route == IssuanceApiRoutes.Acme && !string.IsNullOrWhiteSpace(issue.RaApprovalRef))
                    return Json(HttpStatusCode.Forbidden, IssuanceApiResult.Failure("An ACME order's names are not staff's to approve."));
                if (string.IsNullOrWhiteSpace(issue.RequesterRef))
                    return Json(HttpStatusCode.Forbidden, IssuanceApiResult.Failure("The order does not say who asked for the certificate."));
                var csr = CertificateRequest.LoadSigningRequestPem(issue.CsrPem, HashAlgorithmName.SHA256,
                    CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
                if (FakeNameRule.Refusal(profile, issue, csr.SubjectName) is { } names)
                    return Json(HttpStatusCode.Forbidden, IssuanceApiResult.Failure(names));
                if (FakePurposeRule.Refusal(Catalog.TrustDomains.First(t => t.Id == issue.TrustDomainId), issue.RequestedSans, issue.AuthorizedExchangePurposes) is { } purpose)
                    return Json(HttpStatusCode.Forbidden, IssuanceApiResult.Failure(purpose));

                var dnsNames = issue.RequestedSans.Where(s => s.Type == "Dns").Select(s => s.Value).ToList();
                var leafRequest = new CertificateRequest(csr.SubjectName, csr.PublicKey, HashAlgorithmName.SHA256);
                var san = new SubjectAlternativeNameBuilder();
                dnsNames.ForEach(san.AddDnsName);
                leafRequest.CertificateExtensions.Add(san.Build());
                using (var leaf = leafRequest.Create(_intermediate, DateTimeOffset.UtcNow.AddMinutes(-5),
                    DateTimeOffset.UtcNow.AddDays(30), RandomNumberGenerator.GetBytes(12)))
                {
                    return Json(HttpStatusCode.OK, new IssuanceApiResult
                    {
                        Success = true,
                        CertificatePem = leaf.ExportCertificatePem(),
                        ChainPem = _intermediate.ExportCertificatePem() + "\n" + Root.ExportCertificatePem(),
                        SerialNumber = leaf.SerialNumber,
                        Thumbprint = leaf.Thumbprint,
                    });
                }

            default:
                return new HttpResponseMessage(HttpStatusCode.NotFound);
        }
    }

    private static HttpResponseMessage Json<T>(HttpStatusCode status, T body) => new(status) { Content = JsonContent.Create(body) };
}

/// <summary>
/// The CA's rules about the profile's flags, which names were validated, and the subject, in its order and its words,
/// for the stand-ins.
/// </summary>
internal static class FakeNameRule
{
    public static string? Refusal(CatalogProfile profile, IssuanceApiRequest order, X500DistinguishedName subject)
    {
        var approved = !string.IsNullOrWhiteSpace(order.RaApprovalRef);
        if (!approved && profile.RequiresRaApproval) return NeedsApproval(profile.Name);
        if (!approved && !profile.AllowAutoIssue)
            return $"Certificate Profile '{profile.Name}' does not allow a certificate to be issued on domain validation alone.";
        if (approved)
            return Parts(subject).SequenceEqual(Parts(new X500DistinguishedName(order.ApprovedSubject!))) ? null
                : OtherSubject(subject.Name, order.ApprovedSubject!);

        if (order.RequestedSans.Any(s => !string.Equals(s.Type, "Dns", StringComparison.OrdinalIgnoreCase)))
            return "Only a DNS name can be domain-validated, and no RA approval is present.";
        var validated = order.ValidatedIdentifiers.ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (order.RequestedSans.Any(s => !validated.Contains(s.Value)))
            return "Identifiers are not domain-validated and no RA approval is present.";
        return Parts(subject) is [] or [("2.5.4.3", _)] && Parts(subject).All(p => validated.Contains(p.Value)) ? null
            : $"The CSR's subject is '{subject.Name}'. Without RA approval it may be empty or one common name that is a validated DNS name.";
    }

    public static string NeedsApproval(string profile) =>
        $"Certificate Profile '{profile}' requires Registration Authority approval, and none is present.";

    public static string OtherSubject(string subject, string approved) => $"The CSR's subject is '{subject}', and staff approved '{approved}'.";

    private static List<(string Oid, string Value)> Parts(X500DistinguishedName name) =>
        [.. name.EnumerateRelativeDistinguishedNames().Select(p => (p.GetSingleElementType().Value!, p.GetSingleElementValue()!))];
}

/// <summary>
/// The CA's rule about exchange purposes in names, in its words, for the stand-ins: the TEFCA framework's, so it
/// holds only in a trust domain that adopted TEFCA, and a name anywhere else is not read for a purpose.
/// </summary>
internal static class FakePurposeRule
{
    public static string? Refusal(CatalogTrustDomain trustDomain, IEnumerable<ApiSanEntry> names, IReadOnlyCollection<string> authorized)
    {
        if (trustDomain.TefcaSettings() is not { } tefca) return null;
        var codes = ExchangePurposeSan.Scan(names, tefca.ExchangePurposeQueryParameter).Codes;
        var unauthorized = codes.Except(authorized).Order(StringComparer.Ordinal).ToList();
        return unauthorized.Count == 0 ? null : NotAuthorized(string.Join(", ", unauthorized));
    }

    public static string NotAuthorized(string codes) => $"The subscriber is not authorized for exchange purpose(s): {codes}";

    /// <summary>Has the stand-in CA's trust domain adopt TEFCA, as an Admin of the CA would, with this query parameter set.</summary>
    public static void AdoptTefca(this CatalogTrustDomain trustDomain, string? queryParameter = null)
    {
        trustDomain.StopUsingTefca();
        trustDomain.Frameworks.Add(new CatalogFramework
        {
            Id = TefcaFrameworkSettings.FrameworkId,
            Settings = System.Text.Json.JsonSerializer.SerializeToElement(
                new TefcaFrameworkSettings { ExchangePurposeQueryParameter = queryParameter }, TefcaFrameworkSettings.Json),
        });
    }

    public static void StopUsingTefca(this CatalogTrustDomain trustDomain) =>
        trustDomain.Frameworks.RemoveAll(f => f.Id == TefcaFrameworkSettings.FrameworkId);
}

/// <summary>
/// Stands in for the web servers http-01 fetches reach: what each host serves at each path, and every URL that was
/// asked for. It sits where the real connection would be made, so the validator's own rules still run.
/// </summary>
public sealed class FakeWeb : HttpMessageHandler
{
    private readonly ConcurrentDictionary<string, Func<HttpResponseMessage>> _pages = new();

    /// <summary>Every URL fetched, oldest first.</summary>
    public ConcurrentQueue<Uri> Fetched { get; } = new();

    public void Serve(string host, string path, string body) =>
        _pages[$"http://{host}{path}"] = () => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.ASCII) };

    public void Redirect(string host, string path, string location, HttpStatusCode status = HttpStatusCode.Found) =>
        _pages[$"http://{host}{path}"] = () =>
        {
            var response = new HttpResponseMessage(status);
            response.Headers.TryAddWithoutValidation("Location", location);
            return response;
        };

    /// <summary>Serves the key authorization of <paramref name="token"/> on <paramref name="host"/>, as a client would.</summary>
    public void ServeChallenge(string host, string token, string keyAuthorization) =>
        Serve(host, AcmeHttp01Validator.WellKnownPath + token, keyAuthorization);

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        Fetched.Enqueue(request.RequestUri!);
        return Task.FromResult(_pages.TryGetValue(request.RequestUri!.GetLeftPart(UriPartial.Path), out var page)
            ? page()
            : new HttpResponseMessage(HttpStatusCode.NotFound));
    }
}
