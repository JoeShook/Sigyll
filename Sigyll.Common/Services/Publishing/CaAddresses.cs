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
using Sigyll.Common.Services.Audit;

namespace Sigyll.Common.Services.Publishing;

/// <summary>One of a CA's published addresses, before or after it is stored.</summary>
public sealed record CaAddressEntry(CaAddressKind Kind, string Url, bool IsWritten);

/// <summary>A CA's published addresses, in order.</summary>
public sealed record CaAddressSet(IReadOnlyList<CaAddressEntry> Entries)
{
    public static CaAddressSet None { get; } = new([]);

    /// <summary>The addresses of one kind that certificates the CA issues name.</summary>
    public IReadOnlyList<string> Written(CaAddressKind kind) =>
        Entries.Where(e => e.Kind == kind && e.IsWritten).Select(e => e.Url).ToList();

    /// <summary>Every address of one kind the file is published at: the written ones first.</summary>
    public IReadOnlyList<string> All(CaAddressKind kind) =>
        Entries.Where(e => e.Kind == kind).OrderByDescending(e => e.IsWritten).Select(e => e.Url).ToList();
}

/// <summary>A file Sigyll writes for a CA: a publishing location of its trust domain and the file under it.</summary>
public sealed record CaPublishTarget(string BasePath, string SiteUrl, PublishLocation Location);

/// <summary>
/// The addresses a CA's CRL and certificate are published at. They belong to the CA and are set once: every
/// certificate the CA issues names the written ones, and publishing writes to all of them. Nothing works an address
/// out again at issuance, so two certificates from one CA cannot name different places by accident.
/// </summary>
public static class CaAddresses
{
    /// <summary>Where a CA's files go when nothing else was chosen: <c>crls/{name}.crl</c> and <c>certs/{name}.cer</c> under each base URL.</summary>
    public const string DefaultCrlTemplate = "{BaseUrl}/crls/{CAName}.crl";

    /// <inheritdoc cref="DefaultCrlTemplate"/>
    public const string DefaultCertificateTemplate = "{BaseUrl}/certs/{CAName}.cer";

    private const string BaseUrlToken = "{BaseUrl}";
    private const string CaNameToken = "{CAName}";

    /// <summary>The identity the audit trail shows when Sigyll gives a CA its first addresses itself.</summary>
    public static OperatorIdentity FillActor { get; } = OperatorIdentity.System("address-fill");

    /// <summary>The CA's addresses as stored.</summary>
    public static async Task<CaAddressSet> OfAsync(SigyllDbContext db, int caId, CancellationToken ct = default)
    {
        var rows = await db.CaPublishedAddresses.AsNoTracking()
            .Where(a => a.CaCertificateId == caId)
            .OrderBy(a => a.Kind).ThenBy(a => a.SortOrder).ThenBy(a => a.Id)
            .Select(a => new CaAddressEntry(a.Kind, a.Url, a.IsWritten))
            .ToListAsync(ct);
        return rows.Count == 0 ? CaAddressSet.None : new CaAddressSet(rows);
    }

    /// <summary>The default layout for a CA of this name under these base URLs; nothing without a base URL.</summary>
    public static List<CaAddressEntry> Defaults(IEnumerable<string> baseUrls, string caName)
    {
        var sites = baseUrls.ToList();
        return
        [
            .. Expand(DefaultCrlTemplate, sites, caName).Select(u => new CaAddressEntry(CaAddressKind.Crl, u, true)),
            .. Expand(DefaultCertificateTemplate, sites, caName).Select(u => new CaAddressEntry(CaAddressKind.Certificate, u, true)),
        ];
    }

    /// <summary>
    /// A template written out once per base URL, in the form a certificate carries. A template with no
    /// <c>{BaseUrl}</c> is a full address already and comes back once. One that needs a base URL the trust domain
    /// does not have gives nothing.
    /// </summary>
    public static List<string> Expand(string? template, IReadOnlyList<string> baseUrls, string caName)
    {
        if (string.IsNullOrWhiteSpace(template))
            return [];

        var named = template.Trim().Replace(CaNameToken, caName, StringComparison.OrdinalIgnoreCase);
        var candidates = named.Contains(BaseUrlToken, StringComparison.OrdinalIgnoreCase)
            ? baseUrls.Select(b => named.Replace(BaseUrlToken, b.TrimEnd('/'), StringComparison.OrdinalIgnoreCase))
            : [named];

        var addresses = new List<string>();
        foreach (var candidate in candidates)
        {
            if (Normalize(candidate) is (string url, null) && !addresses.Contains(url, StringComparer.Ordinal))
                addresses.Add(url);
        }

        return addresses;
    }

    /// <summary>
    /// The address as a certificate carries it, or why it can't be one. A name with a space is percent-encoded, so
    /// what is stored and shown is exactly what relying parties will read.
    /// </summary>
    public static (string? Url, string? Error) Normalize(string? typed)
    {
        var text = typed?.Trim() ?? string.Empty;
        if (text.Length == 0)
            return (null, "The address is empty.");
        if (text.Contains(BaseUrlToken, StringComparison.OrdinalIgnoreCase) || text.Contains(CaNameToken, StringComparison.OrdinalIgnoreCase))
            return (null, $"'{text}' still holds a placeholder. Type the full address.");
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") || string.IsNullOrEmpty(uri.Host))
            return (null, $"'{text}' is not a full address. CRL and certificate addresses start with http:// or https://.");
        if (uri.AbsolutePath.EndsWith('/'))
            return (null, $"'{text}' names a folder. The address ends with the file's name.");

        var url = uri.AbsoluteUri;
        return url.Length > 500 ? (null, "The address is longer than 500 characters.") : (url, null);
    }

    /// <summary>
    /// What a CA with no addresses would be given: the default layout under its trust domain's base URLs as the
    /// written addresses, and every other address its unexpired certificates and its sub-CAs name as places to keep
    /// publishing at, so nothing already in use stops resolving. Where every certificate profile the trust domain
    /// offers for certificates signed by a CA spelled out one and the same address template, that layout is kept in
    /// place of the default.
    /// </summary>
    public static async Task<List<CaAddressEntry>> ProposeAsync(SigyllDbContext db, CaCertificate ca, CancellationToken ct = default)
    {
        var baseUrls = await BaseUrlsAsync(db, ca.TrustDomainId, ct);
        var templates = await TrustDomainProfiles.OfferedIn(db, ca.TrustDomainId)
            .Where(p => p.CertificateType != CertificateType.RootCa)
            .Select(p => new { p.IncludeCdp, p.CdpUrlTemplate, p.IncludeAia, p.AiaUrlTemplate })
            .ToListAsync(ct);

        var crlTemplate = Agreed(templates.Where(t => t.IncludeCdp).Select(t => t.CdpUrlTemplate)) ?? DefaultCrlTemplate;
        var certificateTemplate = Agreed(templates.Where(t => t.IncludeAia).Select(t => t.AiaUrlTemplate)) ?? DefaultCertificateTemplate;

        var entries = new List<CaAddressEntry>();
        entries.AddRange(Expand(crlTemplate, baseUrls, ca.Name).Select(u => new CaAddressEntry(CaAddressKind.Crl, u, true)));
        entries.AddRange(Expand(certificateTemplate, baseUrls, ca.Name).Select(u => new CaAddressEntry(CaAddressKind.Certificate, u, true)));

        var named = await PublishedLocations.IssuedAddressesAsync(db, ca.Id, ct);
        AddOthers(entries, CaAddressKind.Crl, named.Crl);
        AddOthers(entries, CaAddressKind.Certificate, named.Certificate);
        return entries;

        // The one template every profile gives, when each gives one; null when any leaves it to the default.
        static string? Agreed(IEnumerable<string?> templates)
        {
            var all = templates.Select(t => t?.Trim()).ToList();
            if (all.Count == 0 || all.Any(string.IsNullOrEmpty))
                return null;
            return all.Distinct(StringComparer.OrdinalIgnoreCase).Count() == 1 ? all[0] : null;
        }

        static void AddOthers(List<CaAddressEntry> entries, CaAddressKind kind, IEnumerable<string> addresses)
        {
            foreach (var address in addresses)
            {
                if (Normalize(address) is (string url, null) && !entries.Any(e => e.Kind == kind && e.Url == url))
                    entries.Add(new CaAddressEntry(kind, url, false));
            }
        }
    }

    /// <summary>
    /// Gives a CA its first addresses if it has never had any (see <see cref="ProposeAsync"/>) and records that in
    /// the audit trail, saving the context. A CA whose addresses were set before, even to none, is left alone. A CA that can be given
    /// none yet (its trust domain has no base URL) is tried again next time. Returns whether addresses were added.
    /// </summary>
    public static async Task<bool> EnsureFilledAsync(SigyllDbContext db, CaCertificate ca, CancellationToken ct = default)
    {
        if (ca.AddressesSetAt != null)
            return false;

        if (await db.CaPublishedAddresses.AnyAsync(a => a.CaCertificateId == ca.Id, ct))
        {
            Track(db, ca).AddressesSetAt = DateTime.UtcNow;
            await db.SaveChangesAsync(ct);
            return false;
        }

        var proposed = await ProposeAsync(db, ca, ct);
        if (proposed.Count == 0)
            return false;

        // The record goes in with the addresses, so there is never one without the other.
        db.AuditEvents.Add(new AuditEvent
        {
            Actor = FillActor.Name, ActorIsSystem = true, Action = AuditActions.CaAddressesSet, Succeeded = true,
            EntityType = "CaCertificate", EntityId = ca.Id, EntityName = ca.Name, Subject = ca.Subject,
            Thumbprint = ca.Thumbprint, TrustDomainId = ca.TrustDomainId,
            Detail = "Published addresses set for the first time. " + Describe(new CaAddressSet(proposed)),
        });
        await StoreAsync(db, ca, proposed, ct);
        return true;
    }

    /// <summary>
    /// Gives every CA that never had addresses its first ones (<see cref="EnsureFilledAsync"/>). Run at start-up, so
    /// a CA that existed before addresses belonged to the CA has them before anything is issued or published.
    /// Returns how many CAs were given addresses.
    /// </summary>
    public static async Task<int> FillAllAsync(SigyllDbContext db, CancellationToken ct = default)
    {
        var filled = 0;
        foreach (var ca in await db.CaCertificates.Where(c => c.AddressesSetAt == null).OrderBy(c => c.Id).ToListAsync(ct))
        {
            if (await EnsureFilledAsync(db, ca, ct))
                filled++;
        }

        return filled;
    }

    /// <summary>
    /// Makes <paramref name="entries"/> the CA's addresses, replacing what it had, marks them as set and saves the
    /// context. The entries are stored as given: check them first with <see cref="Check"/>.
    /// </summary>
    public static async Task StoreAsync(
        SigyllDbContext db, CaCertificate ca, IReadOnlyList<CaAddressEntry> entries, CancellationToken ct = default)
    {
        db.CaPublishedAddresses.RemoveRange(await db.CaPublishedAddresses.Where(a => a.CaCertificateId == ca.Id).ToListAsync(ct));
        db.CaPublishedAddresses.AddRange(Rows(ca.Id, entries));
        Track(db, ca).AddressesSetAt = DateTime.UtcNow;
        await db.SaveChangesAsync(ct);
    }

    /// <summary>The rows for a CA's addresses, in the order given.</summary>
    public static IEnumerable<CaPublishedAddress> Rows(int caId, IEnumerable<CaAddressEntry> entries) =>
        entries.Select((entry, order) => new CaPublishedAddress
        {
            CaCertificateId = caId, Kind = entry.Kind, Url = entry.Url, IsWritten = entry.IsWritten, SortOrder = order,
        });

    /// <summary>
    /// The entries in the form they are stored, or why they can't be: every address full and http or https, none
    /// listed twice for the same file.
    /// </summary>
    public static (List<CaAddressEntry>? Entries, string? Error) Check(IEnumerable<CaAddressEntry> entries)
    {
        var checkedEntries = new List<CaAddressEntry>();
        foreach (var entry in entries)
        {
            var (url, error) = Normalize(entry.Url);
            if (url == null)
                return (null, error);
            if (checkedEntries.Any(e => e.Kind == entry.Kind && e.Url == url))
                return (null, $"'{url}' is listed twice.");
            checkedEntries.Add(entry with { Url = url });
        }

        return (checkedEntries, null);
    }

    /// <summary>The files Sigyll writes for one kind: each of the CA's addresses under a publishing location of its trust domain.</summary>
    public static async Task<List<CaPublishTarget>> PublishTargetsAsync(
        SigyllDbContext db, CaCertificate ca, CaAddressKind kind, CancellationToken ct = default)
    {
        var sites = await db.TrustDomainBaseUrls.AsNoTracking()
            .Where(bu => bu.TrustDomainId == ca.TrustDomainId && bu.PublishingBasePath != null && bu.PublishingBasePath != "")
            .OrderBy(bu => bu.SortOrder).ThenBy(bu => bu.Id)
            .Select(bu => new { bu.Url, bu.PublishingBasePath })
            .ToListAsync(ct);
        if (sites.Count == 0)
            return [];

        await EnsureFilledAsync(db, ca, ct);
        var addresses = (await OfAsync(db, ca.Id, ct)).All(kind);
        return sites
            .SelectMany(site => PublishedLocations.Under(site.Url, addresses)
                .Select(location => new CaPublishTarget(site.PublishingBasePath!, site.Url, location)))
            .ToList();
    }

    /// <summary>The addresses in a sentence, for the audit trail.</summary>
    public static string Describe(CaAddressSet set)
    {
        return $"CRL written into certificates: {Listed(set.Written(CaAddressKind.Crl))}; " +
               $"certificate written into certificates: {Listed(set.Written(CaAddressKind.Certificate))}; " +
               $"CRL also published at: {Listed(Also(CaAddressKind.Crl))}; " +
               $"certificate also published at: {Listed(Also(CaAddressKind.Certificate))}.";

        IEnumerable<string> Also(CaAddressKind kind) => set.Entries.Where(e => e.Kind == kind && !e.IsWritten).Select(e => e.Url);
        static string Listed(IEnumerable<string> urls) => string.Join(", ", urls) is { Length: > 0 } listed ? listed : "none";
    }

    /// <summary>The trust domain's base URLs in the order addresses are written.</summary>
    public static Task<List<string>> BaseUrlsAsync(SigyllDbContext db, int trustDomainId, CancellationToken ct = default) =>
        db.TrustDomainBaseUrls
            .Where(u => u.TrustDomainId == trustDomainId)
            .OrderBy(u => u.SortOrder).ThenBy(u => u.Id)
            .Select(u => u.Url)
            .ToListAsync(ct);

    private static CaCertificate Track(SigyllDbContext db, CaCertificate ca)
    {
        if (db.Entry(ca).State == EntityState.Detached)
            db.CaCertificates.Attach(ca);
        return ca;
    }
}
