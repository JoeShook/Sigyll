#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.ViewModels;

namespace Sigyll.Common.Services;

/// <summary>One organization, app or person of the portal that a certificate names: its id and what it is called.</summary>
public sealed record OriginParty(string Id, string? Name)
{
    /// <summary>The name, or the id where the portal has not said what it is called.</summary>
    public string Label => Name ?? Id;
}

/// <summary>
/// Who stood behind a certificate. <see cref="ThroughPortal"/> false: an operator issued or imported it here, and
/// the rest is empty. <see cref="Person"/> is the account answerable for the order; where the certificate's own row
/// names none and an app ordered it, the app's owner, and <see cref="PersonIsAppOwner"/> says so.
/// </summary>
public sealed record CertificateOrigin(
    bool ThroughPortal, OriginParty? Person, bool PersonIsAppOwner, OriginParty? App, OriginParty? Organization, string? RequestedFor)
{
    public static readonly CertificateOrigin Operator = new(false, null, false, null, null, null);
}

/// <summary>Which certificates a search is after by how they stand now.</summary>
public enum CertificateSearchStatus { Any, Valid, Expiring, Expired, Revoked }

/// <summary>Which certificates a search is after by who made them.</summary>
public enum CertificateSearchSource { Any, Portal, Operator }

/// <summary>What to look for. Every part that is set must hold.</summary>
public sealed class CertificateSearchQuery
{
    /// <summary>Part of a name, subject, alternative name, serial number or thumbprint, of what an app said of whom it
    /// asked for, or of what a person, app or organization is called. Case is ignored.</summary>
    public string? Text { get; set; }

    public int? TrustDomainId { get; set; }
    public string? OrganizationId { get; set; }
    public string? ClientId { get; set; }

    /// <summary>The person answerable: named on the certificate, or the owner of the app it was issued to.</summary>
    public string? PersonId { get; set; }

    public CertificateSearchStatus Status { get; set; }
    public CertificateSearchSource Source { get; set; }

    /// <summary>The most rows to return; the newest come first.</summary>
    public int Take { get; set; } = 200;
}

public sealed record CertificateSearchRow(
    int Id, string Name, string Subject, string? SubjectAltNames, string Thumbprint, string SerialNumber,
    DateTime CreatedAt, DateTime NotAfter, CertificateStatus Status,
    int TrustDomainId, string TrustDomainName, string IssuerName, string? ProfileName, CertificateOrigin Origin);

/// <summary><see cref="Total"/> is how many certificates matched; <see cref="Rows"/> holds the newest of them.</summary>
public sealed record CertificateSearchResult(IReadOnlyList<CertificateSearchRow> Rows, int Total);

/// <summary>What a search can be narrowed to.</summary>
public sealed record CertificateSearchChoices(
    IReadOnlyList<(int Id, string Name)> TrustDomains,
    IReadOnlyList<OriginParty> Organizations,
    IReadOnlyList<OriginParty> Apps,
    IReadOnlyList<OriginParty> People);

/// <summary>
/// Finds end-entity certificates across every trust domain, by what they are and by who asked for them, and says
/// who stood behind one certificate.
/// </summary>
public sealed class CertificateSearchService(IDbContextFactory<SigyllDbContext> dbFactory, IOperatorContext operatorContext)
{
    /// <summary>Days before expiry from which a certificate counts as expiring, as in the trust domain tree.</summary>
    private const int ExpiringDays = 30;

    public async Task<CertificateSearchChoices> ChoicesAsync(CancellationToken ct = default)
    {
        await operatorContext.DemandAsync(Permission.View);
        await using var db = await dbFactory.CreateDbContextAsync(ct);

        var trustDomains = await db.TrustDomains.OrderBy(t => t.Name).Select(t => new { t.Id, t.Name }).ToListAsync(ct);
        var parties = await db.RaParties.AsNoTracking().ToListAsync(ct);

        // Offer what certificates name, with a name where the portal gave one.
        var organizations = await db.IssuedCertificates.Where(c => c.RaOrganizationId != null).Select(c => c.RaOrganizationId!).Distinct().ToListAsync(ct);
        var apps = await db.IssuedCertificates.Where(c => c.ApiClientId != null).Select(c => c.ApiClientId!).Distinct().ToListAsync(ct);
        var people = await db.IssuedCertificates.Where(c => c.RaRequesterId != null).Select(c => c.RaRequesterId!).Distinct().ToListAsync(ct);
        var owners = parties.Where(p => p.Kind == RaPartyKind.ApiClient && p.OwnerPartyId != null && apps.Contains(p.PartyId)).Select(p => p.OwnerPartyId!);

        List<OriginParty> Named(IEnumerable<string> ids, RaPartyKind kind) =>
            [.. ids.Distinct(StringComparer.Ordinal)
                .Select(id => new OriginParty(id, parties.FirstOrDefault(p => p.Kind == kind && p.PartyId == id)?.Name))
                .OrderBy(p => p.Label, StringComparer.OrdinalIgnoreCase)];

        return new CertificateSearchChoices(
            [.. trustDomains.Select(t => (t.Id, t.Name))],
            Named(organizations, RaPartyKind.Organization),
            Named(apps, RaPartyKind.ApiClient),
            Named(people.Concat(owners), RaPartyKind.Person));
    }

    public async Task<CertificateSearchResult> SearchAsync(CertificateSearchQuery query, CancellationToken ct = default)
    {
        await operatorContext.DemandAsync(Permission.View);
        await using var db = await dbFactory.CreateDbContextAsync(ct);

        var now = DateTime.UtcNow;
        var soon = now.AddDays(ExpiringDays);
        var found = db.IssuedCertificates.AsNoTracking().Where(c => !c.IsArchived && !c.IssuingCaCertificate.IsArchived);

        if (query.TrustDomainId is { } trustDomainId)
            found = found.Where(c => c.IssuingCaCertificate.TrustDomainId == trustDomainId);
        if (!string.IsNullOrWhiteSpace(query.OrganizationId))
            found = found.Where(c => c.RaOrganizationId == query.OrganizationId);
        if (!string.IsNullOrWhiteSpace(query.ClientId))
            found = found.Where(c => c.ApiClientId == query.ClientId);
        if (!string.IsNullOrWhiteSpace(query.PersonId))
        {
            var person = query.PersonId;
            var theirApps = await AppsOwnedByAsync(db, [person], ct);
            found = found.Where(c => c.RaRequesterId == person
                || (c.RaRequesterId == null && c.ApiClientId != null && theirApps.Contains(c.ApiClientId)));
        }

        found = query.Source switch
        {
            CertificateSearchSource.Portal => found.Where(c => c.IssuedThroughRa),
            CertificateSearchSource.Operator => found.Where(c => !c.IssuedThroughRa),
            _ => found,
        };
        found = query.Status switch
        {
            CertificateSearchStatus.Revoked => found.Where(c => c.IsRevoked),
            CertificateSearchStatus.Expired => found.Where(c => !c.IsRevoked && c.NotAfter <= now),
            CertificateSearchStatus.Expiring => found.Where(c => !c.IsRevoked && c.NotAfter > now && c.NotAfter <= soon),
            CertificateSearchStatus.Valid => found.Where(c => !c.IsRevoked && c.NotAfter > now),
            _ => found,
        };

        if (!string.IsNullOrWhiteSpace(query.Text))
        {
            var text = query.Text.Trim().ToLower();
            // Who is called that, by kind; a certificate names them by id.
            var called = await db.RaParties.AsNoTracking().Where(p => p.Name.ToLower().Contains(text))
                .Select(p => new { p.Kind, p.PartyId }).ToListAsync(ct);
            var organizations = called.Where(p => p.Kind == RaPartyKind.Organization).Select(p => p.PartyId).ToList();
            var people = called.Where(p => p.Kind == RaPartyKind.Person).Select(p => p.PartyId).ToList();
            var apps = called.Where(p => p.Kind == RaPartyKind.ApiClient).Select(p => p.PartyId)
                .Concat(await AppsOwnedByAsync(db, people, ct)).Distinct().ToList();

            found = found.Where(c =>
                c.Name.ToLower().Contains(text)
                || c.Subject.ToLower().Contains(text)
                || (c.SubjectAltNames != null && c.SubjectAltNames.ToLower().Contains(text))
                || c.SerialNumber.ToLower().Contains(text)
                || c.Thumbprint.ToLower().Contains(text)
                || (c.RaRequestedFor != null && c.RaRequestedFor.ToLower().Contains(text))
                || (c.ApiClientId != null && (c.ApiClientId.ToLower().Contains(text) || apps.Contains(c.ApiClientId)))
                || (c.RaOrganizationId != null && (c.RaOrganizationId.ToLower().Contains(text) || organizations.Contains(c.RaOrganizationId)))
                || (c.RaRequesterId != null && people.Contains(c.RaRequesterId)));
        }

        var total = await found.CountAsync(ct);
        var page = await found
            .OrderByDescending(c => c.CreatedAt).ThenByDescending(c => c.Id)
            .Take(Math.Clamp(query.Take, 1, 1000))
            .Select(c => new
            {
                c.Id, c.Name, c.Subject, c.SubjectAltNames, c.Thumbprint, c.SerialNumber, c.CreatedAt, c.NotAfter, c.IsRevoked,
                TrustDomainId = c.IssuingCaCertificate.TrustDomainId,
                TrustDomainName = c.IssuingCaCertificate.TrustDomain.Name,
                IssuerName = c.IssuingCaCertificate.Name,
                ProfileName = c.Profile != null ? c.Profile.Name : null,
                c.IssuedThroughRa, c.ApiClientId, c.RaOrganizationId, c.RaRequesterId, c.RaRequestedFor,
            })
            .ToListAsync(ct);

        var names = await NamesAsync(db, page.Select(c => (c.ApiClientId, c.RaOrganizationId, c.RaRequesterId)), ct);
        return new CertificateSearchResult(
            [.. page.Select(c => new CertificateSearchRow(
                c.Id, c.Name, c.Subject, c.SubjectAltNames, c.Thumbprint, c.SerialNumber, c.CreatedAt, c.NotAfter,
                c.IsRevoked ? CertificateStatus.Revoked
                    : c.NotAfter <= now ? CertificateStatus.Expired
                    : c.NotAfter <= soon ? CertificateStatus.Expiring : CertificateStatus.Valid,
                c.TrustDomainId, c.TrustDomainName, c.IssuerName, c.ProfileName,
                names.Origin(c.IssuedThroughRa, c.ApiClientId, c.RaOrganizationId, c.RaRequesterId, c.RaRequestedFor)))],
            total);
    }

    /// <summary>Who stood behind one issued certificate; null when there is no such certificate.</summary>
    public async Task<CertificateOrigin?> OriginAsync(int issuedCertificateId, CancellationToken ct = default)
    {
        await operatorContext.DemandAsync(Permission.View);
        await using var db = await dbFactory.CreateDbContextAsync(ct);

        var c = await db.IssuedCertificates.AsNoTracking().Where(x => x.Id == issuedCertificateId)
            .Select(x => new { x.IssuedThroughRa, x.ApiClientId, x.RaOrganizationId, x.RaRequesterId, x.RaRequestedFor })
            .FirstOrDefaultAsync(ct);
        if (c is null) return null;

        var names = await NamesAsync(db, [(c.ApiClientId, c.RaOrganizationId, c.RaRequesterId)], ct);
        return names.Origin(c.IssuedThroughRa, c.ApiClientId, c.RaOrganizationId, c.RaRequesterId, c.RaRequestedFor);
    }

    private static async Task<List<string>> AppsOwnedByAsync(SigyllDbContext db, IReadOnlyCollection<string> people, CancellationToken ct) =>
        people.Count == 0 ? []
            : await db.RaParties.Where(p => p.Kind == RaPartyKind.ApiClient && p.OwnerPartyId != null && people.Contains(p.OwnerPartyId))
                .Select(p => p.PartyId).ToListAsync(ct);

    private static async Task<PartyNames> NamesAsync(SigyllDbContext db,
        IEnumerable<(string? App, string? Organization, string? Person)> named, CancellationToken ct)
    {
        var rows = named.ToList();
        var ids = rows.SelectMany(r => new[] { r.App, r.Organization, r.Person }).OfType<string>().Distinct().ToList();
        if (ids.Count == 0) return new PartyNames([]);

        var parties = await db.RaParties.AsNoTracking().Where(p => ids.Contains(p.PartyId)).ToListAsync(ct);
        // An app's owner is named through the app, so may not be among the ids asked for.
        var owners = parties.Where(p => p.Kind == RaPartyKind.ApiClient && p.OwnerPartyId != null).Select(p => p.OwnerPartyId!)
            .Except(parties.Where(p => p.Kind == RaPartyKind.Person).Select(p => p.PartyId)).Distinct().ToList();
        if (owners.Count > 0)
            parties.AddRange(await db.RaParties.AsNoTracking()
                .Where(p => p.Kind == RaPartyKind.Person && owners.Contains(p.PartyId)).ToListAsync(ct));
        return new PartyNames(parties);
    }

    private sealed class PartyNames(List<RaParty> parties)
    {
        private readonly Dictionary<(RaPartyKind, string), RaParty> _byId = parties.ToDictionary(p => (p.Kind, p.PartyId));

        private OriginParty? Party(RaPartyKind kind, string? id) =>
            id is null ? null : new OriginParty(id, _byId.GetValueOrDefault((kind, id))?.Name);

        public CertificateOrigin Origin(bool throughPortal, string? app, string? organization, string? person, string? requestedFor)
        {
            if (!throughPortal) return CertificateOrigin.Operator;
            var owner = person is null && app is not null ? _byId.GetValueOrDefault((RaPartyKind.ApiClient, app))?.OwnerPartyId : null;
            return new CertificateOrigin(true, Party(RaPartyKind.Person, person ?? owner), person is null && owner is not null,
                Party(RaPartyKind.ApiClient, app), Party(RaPartyKind.Organization, organization), requestedFor);
        }
    }
}
