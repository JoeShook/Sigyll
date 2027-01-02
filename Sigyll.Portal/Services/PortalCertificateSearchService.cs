#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Services.Staff;

namespace Sigyll.Portal.Services;

/// <summary>How a certificate was asked for.</summary>
public enum PortalCertificateSource
{
    Any,

    /// <summary>An app ordered it through the API.</summary>
    Api,

    /// <summary>A person asked for it on the portal's pages.</summary>
    Request,

    /// <summary>An ACME client ordered it.</summary>
    Acme,
}

/// <summary>Which certificates a search is after by whether they were revoked.</summary>
public enum PortalCertificateState { Any, NotRevoked, Revoked }

/// <summary>What to look for. Every part that is set must hold.</summary>
public sealed class PortalCertificateQuery
{
    /// <summary>Part of a subject, a name on the certificate, a serial number, a trust domain or profile, or of what
    /// a person, an app or an organization is called. Case is ignored.</summary>
    public string? Text { get; set; }

    public int? OrganizationId { get; set; }

    /// <summary>The account answerable: who made the request, owns the app, or holds the ACME account.</summary>
    public string? PersonId { get; set; }

    public PortalCertificateSource Source { get; set; }
    public PortalCertificateState State { get; set; }

    /// <summary>The most rows to return; the newest come first.</summary>
    public int Take { get; set; } = 200;
}

/// <summary>
/// One certificate the portal had issued. <see cref="Person"/> is the account answerable for it, null when the
/// account is gone or an ACME account is bound to no one. <see cref="NotAfter"/> is null when it is not on record
/// and the certificate kept can't be read.
/// </summary>
public sealed record PortalCertificateRow(
    PortalCertificateSource Source, string Key, string? Subject, IReadOnlyList<string> Names, string SerialNumber,
    DateTime IssuedAt, DateTime? NotAfter, bool Revoked, string TrustDomainName, string ProfileName,
    int? OrganizationId, string? Organization, string? PersonId, string? Person,
    string? AppName, string? AppClientId, string? RequestedFor);

/// <summary><see cref="Total"/> is how many certificates matched; <see cref="Rows"/> holds the newest of them.</summary>
public sealed record PortalCertificateResult(IReadOnlyList<PortalCertificateRow> Rows, int Total);

/// <summary>What a search can be narrowed to.</summary>
public sealed record PortalCertificateChoices(
    IReadOnlyList<(int Id, string Name)> Organizations, IReadOnlyList<(string Id, string Name)> People);

/// <summary>
/// Finds, for staff, every certificate the portal had issued, however it was asked for: by an app through the API,
/// by a person on the pages, or by an ACME client. Each is found by what it is, by the organization it was for, and
/// by the person answerable for it.
/// </summary>
public sealed class PortalCertificateSearchService(PortalDbContext db)
{
    private const string OnlyStaff = "Only RA staff and portal admins search everyone's certificates.";

    public async Task<PortalCertificateChoices> ChoicesAsync(ClaimsPrincipal staff, CancellationToken ct = default)
    {
        StaffAuthority.DemandStaffSession(staff, OnlyStaff);

        var organizations = await db.Organizations.AsNoTracking().OrderBy(o => o.Name).Select(o => new { o.Id, o.Name }).ToListAsync(ct);
        // People a certificate can name: owners of apps, people who made a request, holders of an ACME account.
        var accounts = (await db.ApiClients.Select(c => c.OwnerUserId).Distinct().ToListAsync(ct))
            .Concat(await db.CertificateRequests.Select(r => r.RequesterId).Distinct().ToListAsync(ct))
            .Concat(await db.AcmeAccounts.Where(a => a.UserId != null).Select(a => a.UserId!).Distinct().ToListAsync(ct))
            .Distinct().ToList();
        var people = await db.Users.AsNoTracking().Where(u => accounts.Contains(u.Id))
            .Select(u => new { u.Id, Name = u.Email ?? u.UserName ?? u.Id }).ToListAsync(ct);

        return new PortalCertificateChoices(
            [.. organizations.Select(o => (o.Id, o.Name))],
            [.. people.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).Select(p => (p.Id, p.Name))]);
    }

    public async Task<PortalCertificateResult> SearchAsync(ClaimsPrincipal staff, PortalCertificateQuery query, CancellationToken ct = default)
    {
        StaffAuthority.DemandStaffSession(staff, OnlyStaff);

        var take = Math.Clamp(query.Take, 1, 1000);
        var organization = query.OrganizationId;
        var person = string.IsNullOrWhiteSpace(query.PersonId) ? null : query.PersonId;

        // Who is called what the text says; certificates name them by id.
        string? like = null;
        var likeInJson = "";
        List<int> organizationsCalled = [];
        List<string> peopleCalled = [];
        if (!string.IsNullOrWhiteSpace(query.Text))
        {
            var text = query.Text.Trim();
            like = Containing(text);
            // The names are kept as JSON, which writes some signs (& + ' and letters with accents) as escapes.
            likeInJson = Containing(JsonEncodedText.Encode(text).ToString());
            organizationsCalled = await db.Organizations.Where(o => EF.Functions.ILike(o.Name, like, "\\")).Select(o => o.Id).ToListAsync(ct);
            peopleCalled = await db.Users.Where(u => EF.Functions.ILike(u.Email ?? "", like, "\\") || EF.Functions.ILike(u.UserName ?? "", like, "\\"))
                .Select(u => u.Id).ToListAsync(ct);
        }

        var rows = new List<PortalCertificateRow>();
        var total = 0;

        if (query.Source is PortalCertificateSource.Any or PortalCertificateSource.Api)
        {
            var found = db.ApiCertificates.AsNoTracking().Where(c => c.SerialNumber != null);
            if (organization is not null) found = found.Where(c => c.OrganizationId == organization);
            if (person is not null) found = found.Where(c => c.ApiClient.OwnerUserId == person);
            found = query.State switch
            {
                PortalCertificateState.Revoked => found.Where(c => c.Status == ApiCertificateStatus.Revoked),
                PortalCertificateState.NotRevoked => found.Where(c => c.Status != ApiCertificateStatus.Revoked),
                _ => found,
            };
            if (like is not null)
                found = found.Where(c =>
                    EF.Functions.ILike(c.SerialNumber ?? "", like, "\\") || EF.Functions.ILike(c.Subject ?? "", like, "\\")
                    || EF.Functions.ILike(c.SubjectAltNames, likeInJson, "\\") || EF.Functions.ILike(c.Requester ?? "", like, "\\")
                    || EF.Functions.ILike(c.TrustDomainName, like, "\\") || EF.Functions.ILike(c.ProfileName, like, "\\")
                    || EF.Functions.ILike(c.ApiClient.Name, like, "\\") || EF.Functions.ILike(c.ApiClient.ClientId, like, "\\")
                    || peopleCalled.Contains(c.ApiClient.OwnerUserId)
                    || (c.OrganizationId != null && organizationsCalled.Contains(c.OrganizationId.Value)));

            total += await found.CountAsync(ct);
            var page = await found.OrderByDescending(c => c.CreatedAt).Take(take)
                .Select(c => new
                {
                    c.Id, c.Subject, c.SubjectAltNames, c.SerialNumber, c.CreatedAt, c.NotAfter, c.Status, c.TrustDomainName, c.ProfileName,
                    c.OrganizationId, c.Requester, AppName = c.ApiClient.Name, c.ApiClient.ClientId, c.ApiClient.OwnerUserId,
                }).ToListAsync(ct);
            rows.AddRange(page.Select(c => new PortalCertificateRow(
                PortalCertificateSource.Api, $"api-{c.Id}", c.Subject, NamesIn(c.SubjectAltNames), c.SerialNumber!, c.CreatedAt, c.NotAfter,
                c.Status == ApiCertificateStatus.Revoked, c.TrustDomainName, c.ProfileName,
                c.OrganizationId, null, c.OwnerUserId, null, c.AppName, c.ClientId, c.Requester)));
        }

        if (query.Source is PortalCertificateSource.Any or PortalCertificateSource.Request)
        {
            var found = db.CertificateRequests.AsNoTracking().Where(r => r.SerialNumber != null);
            if (organization is not null) found = found.Where(r => r.OrganizationId == organization);
            if (person is not null) found = found.Where(r => r.RequesterId == person);
            found = query.State switch
            {
                PortalCertificateState.Revoked => found.Where(r => r.Status == RequestStatus.Revoked),
                PortalCertificateState.NotRevoked => found.Where(r => r.Status != RequestStatus.Revoked),
                _ => found,
            };
            if (like is not null)
                found = found.Where(r =>
                    EF.Functions.ILike(r.SerialNumber ?? "", like, "\\") || EF.Functions.ILike(r.SubjectDn, like, "\\")
                    || EF.Functions.ILike(r.RequestedSansJson ?? "", likeInJson, "\\")
                    || EF.Functions.ILike(r.TrustDomainName, like, "\\") || EF.Functions.ILike(r.ProfileName, like, "\\")
                    || peopleCalled.Contains(r.RequesterId)
                    || (r.OrganizationId != null && organizationsCalled.Contains(r.OrganizationId.Value)));

            total += await found.CountAsync(ct);
            var page = await found.OrderByDescending(r => r.IssuedAt ?? r.CreatedAt).Take(take)
                .Select(r => new
                {
                    r.Id, r.SubjectDn, r.RequestedSansJson, r.SerialNumber, r.IssuedAt, r.CreatedAt, r.Status, r.CertificatePem,
                    r.TrustDomainName, r.ProfileName, r.OrganizationId, r.RequesterId,
                }).ToListAsync(ct);
            rows.AddRange(page.Select(r => new PortalCertificateRow(
                PortalCertificateSource.Request, $"request-{r.Id}", r.SubjectDn, NamesIn(r.RequestedSansJson), r.SerialNumber!,
                r.IssuedAt ?? r.CreatedAt, ExpiryOf(r.CertificatePem), r.Status == RequestStatus.Revoked, r.TrustDomainName, r.ProfileName,
                r.OrganizationId, null, r.RequesterId, null, null, null, null)));
        }

        // An ACME order is never marked revoked here, so a search for revoked ones finds none of them.
        if (query.Source is PortalCertificateSource.Any or PortalCertificateSource.Acme && query.State != PortalCertificateState.Revoked)
        {
            var found = db.AcmeOrders.AsNoTracking().Where(o => o.SerialNumber != null);
            if (organization is not null) found = found.Where(o => o.Account.OrganizationId == organization);
            if (person is not null) found = found.Where(o => o.Account.UserId == person);
            if (like is not null)
                found = found.Where(o =>
                    EF.Functions.ILike(o.SerialNumber ?? "", like, "\\") || EF.Functions.ILike(o.IdentifiersJson, likeInJson, "\\")
                    || EF.Functions.ILike(o.TrustDomainName, like, "\\") || EF.Functions.ILike(o.ProfileName, like, "\\")
                    || (o.Account.UserId != null && peopleCalled.Contains(o.Account.UserId))
                    || (o.Account.OrganizationId != null && organizationsCalled.Contains(o.Account.OrganizationId.Value)));

            total += await found.CountAsync(ct);
            var page = await found.OrderByDescending(o => o.IssuedAt ?? o.CreatedAt).Take(take)
                .Select(o => new
                {
                    o.Id, o.IdentifiersJson, o.SerialNumber, o.IssuedAt, o.CreatedAt, o.CertificatePem, o.TrustDomainName, o.ProfileName,
                    o.Account.OrganizationId, o.Account.UserId,
                }).ToListAsync(ct);
            rows.AddRange(page.Select(o => new PortalCertificateRow(
                PortalCertificateSource.Acme, $"acme-{o.Id:N}", null, NamesIn(o.IdentifiersJson), o.SerialNumber!,
                o.IssuedAt ?? o.CreatedAt, ExpiryOf(o.CertificatePem), false, o.TrustDomainName, o.ProfileName,
                o.OrganizationId, null, o.UserId, null, null, null, null)));
        }

        rows = [.. rows.OrderByDescending(r => r.IssuedAt).Take(take)];

        var organizationIds = rows.Select(r => r.OrganizationId).OfType<int>().Distinct().ToList();
        var organizationNames = await db.Organizations.AsNoTracking().Where(o => organizationIds.Contains(o.Id))
            .ToDictionaryAsync(o => o.Id, o => o.Name, ct);
        var personIds = rows.Select(r => r.PersonId).OfType<string>().Distinct().ToList();
        var personNames = await db.Users.AsNoTracking().Where(u => personIds.Contains(u.Id))
            .ToDictionaryAsync(u => u.Id, u => u.Email ?? u.UserName ?? u.Id, ct);

        return new PortalCertificateResult(
            [.. rows.Select(r => r with
            {
                Organization = r.OrganizationId is { } id ? organizationNames.GetValueOrDefault(id) : null,
                Person = r.PersonId is { } account ? personNames.GetValueOrDefault(account) : null,
            })],
            total);
    }

    /// <summary>A LIKE pattern for <paramref name="text"/> anywhere, each of its signs standing for itself.</summary>
    private static string Containing(string text) => $"%{text.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_")}%";

    /// <summary>The names in a stored list: strings, or entries with a type and a value. Nothing for what can't be read.</summary>
    internal static IReadOnlyList<string> NamesIn(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Array) return [];
            var names = new List<string>();
            foreach (var entry in document.RootElement.EnumerateArray())
            {
                if (entry.ValueKind == JsonValueKind.String)
                    names.Add(entry.GetString()!);
                else if (entry.ValueKind == JsonValueKind.Object)
                {
                    var value = entry.EnumerateObject().FirstOrDefault(p => p.NameEquals("value") || p.NameEquals("Value")).Value;
                    if (value.ValueKind == JsonValueKind.String) names.Add(value.GetString()!);
                }
            }
            return names;
        }
        catch (JsonException)
        {
            return [];
        }
    }

    /// <summary>When the first certificate in a PEM text expires (UTC); null when there is none to read.</summary>
    internal static DateTime? ExpiryOf(string? pem)
    {
        if (string.IsNullOrWhiteSpace(pem)) return null;
        try
        {
            using var certificate = X509Certificate2.CreateFromPem(pem);
            return certificate.NotAfter.ToUniversalTime();
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or ArgumentException)
        {
            return null;
        }
    }
}
