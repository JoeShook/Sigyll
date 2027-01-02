#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Tests;
using CertificateRequest = Sigyll.Portal.Data.Entities.CertificateRequest;
using X509Request = System.Security.Cryptography.X509Certificates.CertificateRequest;

namespace Sigyll.Portal.Integration.Tests.Staff;

/// <summary>
/// Certificates on record in the shared test database as each of the three ways of asking leaves them, for the
/// search to find. Every trust domain they name holds <see cref="Tag"/>, so a search for it finds these and no other
/// test's. They are deleted with this, and so are the people, apps and organizations made here.
/// </summary>
internal sealed class CertificateSearchRecords(PortalApp app) : IAsyncDisposable
{
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);

    private readonly List<string> _people = [];
    private readonly List<int> _organizations = [];
    private readonly List<int> _apps = [];
    private readonly List<int> _requests = [];
    private readonly List<Guid> _accounts = [];

    public string Tag { get; } = $"t{Guid.NewGuid():N}"[..12];

    /// <summary>What every certificate here names as its trust domain unless the test says otherwise.</summary>
    public string TrustDomain => $"Trust {Tag}";

    public async Task<T> WithDbAsync<T>(Func<PortalDbContext, Task<T>> work)
    {
        using var scope = app.Factory.Services.CreateScope();
        return await work(scope.ServiceProvider.GetRequiredService<PortalDbContext>());
    }

    private Task AddAsync(object row) => WithDbAsync(db => { db.Add(row); return db.SaveChangesAsync(); });

    /// <summary>An account; returns its id.</summary>
    public async Task<string> PersonAsync(string? email, string? userName = null)
    {
        userName ??= email;
        var person = new PortalUser
        {
            UserName = userName, NormalizedUserName = userName?.ToUpperInvariant(), Email = email, NormalizedEmail = email?.ToUpperInvariant(),
            SecurityStamp = Guid.NewGuid().ToString("N"),
        };
        await AddAsync(person);
        _people.Add(person.Id);
        return person.Id;
    }

    public async Task<int> OrganizationAsync(string name)
    {
        var organization = new Organization { Name = name };
        await AddAsync(organization);
        _organizations.Add(organization.Id);
        return organization.Id;
    }

    public Task DeleteOrganizationAsync(int id) => WithDbAsync(db => db.Organizations.Where(o => o.Id == id).ExecuteDeleteAsync());
    public Task DeletePersonAsync(string id) => WithDbAsync(db => db.Users.Where(u => u.Id == id).ExecuteDeleteAsync());

    public async Task<ApiClient> AppAsync(string ownerId, string name, int? organizationId = null, string? clientId = null)
    {
        var client = new ApiClient
        {
            ClientId = clientId ?? $"api-{Guid.NewGuid():N}", Name = name, OwnerUserId = ownerId, OrganizationId = organizationId, Status = ApiClientStatus.Approved,
        };
        await AddAsync(client);
        _apps.Add(client.Id);
        return client;
    }

    /// <summary>A certificate an app ordered; returns its serial number. <paramref name="organizationId"/> is the order's own.</summary>
    public async Task<string> ApiAsync(ApiClient client, int minutesAgo, int? organizationId = null, Action<ApiCertificate>? change = null, string? name = null)
    {
        var certificate = new ApiCertificate
        {
            ApiClientId = client.Id, OrganizationId = organizationId, TrustDomainName = TrustDomain, ProfileName = "Client", Subject = $"CN={Tag}-api",
            SubjectAltNames = Names(name ?? "https://api.example.test/fhir"), Status = ApiCertificateStatus.Issued, SerialNumber = Serial(),
            NotAfter = DateTime.UtcNow.AddDays(90), CreatedAt = DateTime.UtcNow.AddMinutes(-minutesAgo),
        };
        change?.Invoke(certificate);
        await AddAsync(certificate);
        return certificate.SerialNumber!;
    }

    /// <summary>A certificate a person asked for on the pages; returns its serial number.</summary>
    public async Task<string> RequestAsync(string requesterId, int minutesAgo, int? organizationId = null, Action<CertificateRequest>? change = null, string? name = null)
    {
        var at = DateTime.UtcNow.AddMinutes(-minutesAgo);
        var request = new CertificateRequest
        {
            RequesterId = requesterId, OrganizationId = organizationId, TrustDomainName = TrustDomain, ProfileName = "TLS Server", SubjectDn = $"CN={Tag}-request",
            // As the portal keeps them.
            RequestedSansJson = JsonSerializer.Serialize(new[] { new Sigyll.Contracts.ApiSanEntry { Type = "Dns", Value = name ?? "request.example.test" } }, Web),
            CsrPem = "csr", Status = RequestStatus.Issued, SerialNumber = Serial(), CreatedAt = at, IssuedAt = at, CertificatePem = Pem(DateTimeOffset.UtcNow.AddDays(60)),
        };
        change?.Invoke(request);
        await AddAsync(request);
        _requests.Add(request.Id);
        return request.SerialNumber!;
    }

    /// <summary>A certificate an ACME client ordered under an account bound to this person, or to no one; returns its serial number.</summary>
    public async Task<string> AcmeAsync(string? personId, int minutesAgo, int? organizationId = null, Action<AcmeOrder>? change = null, string? name = null)
    {
        var at = DateTime.UtcNow.AddMinutes(-minutesAgo);
        var account = new AcmeAccount { Id = Guid.NewGuid(), KeyThumbprint = Guid.NewGuid().ToString("N"), KeyJson = "{}", UserId = personId, OrganizationId = organizationId };
        var order = new AcmeOrder
        {
            Id = Guid.NewGuid(), Account = account, Status = AcmeOrderStatus.Valid, TrustDomainName = TrustDomain, ProfileName = "TLS Server",
            IdentifiersJson = JsonSerializer.Serialize(new[] { name ?? "acme.example.test" }), SerialNumber = Serial(), CreatedAt = at, IssuedAt = at,
            ExpiresAt = at.AddDays(7), CertificatePem = Pem(DateTimeOffset.UtcNow.AddDays(30)),
        };
        change?.Invoke(order);
        await AddAsync(order);
        _accounts.Add(account.Id);
        return order.SerialNumber!;
    }

    /// <summary>Names as the portal keeps them for an app's certificate.</summary>
    public static string Names(params string[] uris) => JsonSerializer.Serialize(uris.Select(u => new { type = "uri", value = u }), Web);

    /// <summary>A certificate that expires then, as PEM.</summary>
    public static string Pem(DateTimeOffset expires)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = new X509Request("CN=search.example.test", key, HashAlgorithmName.SHA256).CreateSelfSigned(expires.AddDays(-365), expires);
        return certificate.ExportCertificatePem();
    }

    private static string Serial() => Convert.ToHexString(RandomNumberGenerator.GetBytes(12));

    public async ValueTask DisposeAsync()
    {
        await WithDbAsync(db => db.ApiCertificates.Where(c => _apps.Contains(c.ApiClientId)).ExecuteDeleteAsync());
        await WithDbAsync(db => db.ApiClients.Where(c => _apps.Contains(c.Id)).ExecuteDeleteAsync());
        await WithDbAsync(db => db.CertificateRequests.Where(r => _requests.Contains(r.Id)).ExecuteDeleteAsync());
        await WithDbAsync(db => db.AcmeAccounts.Where(a => _accounts.Contains(a.Id)).ExecuteDeleteAsync());
        await WithDbAsync(db => db.Users.Where(u => _people.Contains(u.Id)).ExecuteDeleteAsync());
        await WithDbAsync(db => db.Organizations.Where(o => _organizations.Contains(o.Id)).ExecuteDeleteAsync());
    }

    /// <summary>Signs a new account in through the login page, with an authenticator code when it has one.</summary>
    public static async Task<HttpClient> SignedInAsync(PortalApp app, bool authenticator, params string[] roles)
    {
        var email = $"search-{Guid.NewGuid():N}@example.test";
        var key = await app.CreateUserAsync(email, authenticator, roles: roles);
        var browser = app.Browser();
        var page = await Browser.SubmitAsync(browser, "/Account/Login", "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email, ["Input.Password"] = PortalApp.Password,
        });
        if (key is not null)
            await Browser.SubmitAsync(browser, page.PathAndQuery, "login-with-2fa", new Dictionary<string, string> { ["Input.TwoFactorCode"] = Totp.Code(key) });
        return browser;
    }
}
