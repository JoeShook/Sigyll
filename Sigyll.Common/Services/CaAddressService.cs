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
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Org.BouncyCastle.X509;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Downloads;
using Sigyll.Common.Services.Pqc;
using Sigyll.Common.Services.Publishing;
using BcX509Certificate = Org.BouncyCastle.X509.X509Certificate;

namespace Sigyll.Common.Services;

/// <summary>One of a CA's published addresses as its page shows it.</summary>
/// <param name="SigyllPublishes">The address lies under a publishing location of the trust domain, so Sigyll writes the file. Otherwise someone else must put it there.</param>
/// <param name="InUse">An unexpired certificate this CA issued, or one of its sub-CAs, names the address.</param>
public sealed record CaAddressView(CaAddressKind Kind, string Url, bool IsWritten, bool SigyllPublishes, bool InUse);

/// <summary>A CA's published addresses and what an operator needs to judge them.</summary>
/// <param name="HasIssuer">The CA was signed by another CA here, so its own certificate names that CA's addresses.</param>
public sealed record CaAddressesView(
    int CaId, string CaName, bool HasBaseUrl, bool HasIssuer, IReadOnlyList<CaAddressView> Addresses,
    IReadOnlyList<CaAddressEntry> Defaults)
{
    public IEnumerable<CaAddressView> Written(CaAddressKind kind) => Addresses.Where(a => a.Kind == kind && a.IsWritten);
    public IEnumerable<CaAddressView> Also(CaAddressKind kind) => Addresses.Where(a => a.Kind == kind && !a.IsWritten);
}

/// <summary>What saving a CA's addresses did.</summary>
/// <param name="Error">Why nothing was saved; null when it was.</param>
/// <param name="PublishProblem">The addresses were saved, but a file could not be written at one of them.</param>
public sealed record CaAddressSaveResult(string? Error, string? PublishProblem = null)
{
    public bool Saved => Error == null;
}

/// <summary>What was found at one of a CA's published addresses.</summary>
public enum CaAddressOutcome
{
    /// <summary>The address answers with this CA's certificate, or with a CRL this CA signed.</summary>
    Right,

    /// <summary>The address answers with something else.</summary>
    SomethingElse,

    /// <summary>The address gave no file.</summary>
    NoAnswer,

    /// <summary>The address is under no safe download URL, so it was not asked.</summary>
    NotListed,
}

/// <summary>One of a CA's published addresses as a download found it.</summary>
/// <param name="Detail">What came back, in a sentence.</param>
public sealed record CaAddressCheck(CaAddressKind Kind, string Url, bool IsWritten, CaAddressOutcome Outcome, string Detail);

/// <summary>A certificate whose CRL or issuer address is not the one its issuing CA writes now.</summary>
/// <param name="IsCa">A CA certificate, which can be re-signed with the current addresses; an end-entity certificate is replaced by renewing it.</param>
/// <param name="CanResign">For a CA certificate: its key and its issuer's are both held in a P12 file here, which re-signing needs.</param>
public sealed record AddressMismatch(
    bool IsCa, int Id, int TrustDomainId, string TrustDomain, int IssuingCaId, string IssuingCa, string Name,
    string SerialNumber, DateTime NotAfter, IReadOnlyList<string> NamesCrl, IReadOnlyList<string> NamesCertificate,
    IReadOnlyList<string> CaWritesCrl, IReadOnlyList<string> CaWritesCertificate, bool CanResign);

/// <summary>What a check of the addresses certificates carry found.</summary>
public sealed record AddressMismatchReport(int Checked, IReadOnlyList<AddressMismatch> Mismatches);

/// <summary>
/// Shows and changes the addresses a CA's CRL and certificate are published at (<see cref="CaAddresses"/>), and
/// finds certificates that still name other addresses.
/// </summary>
public class CaAddressService(
    IDbContextFactory<SigyllDbContext> dbFactory,
    IOperatorContext operatorContext,
    AuditTrail audit,
    ILogger<CaAddressService> logger,
    PublishedFiles? publishedFiles = null,
    SafeDownloader? downloader = null)
{
    private readonly PublishedFiles _publishedFiles = publishedFiles ?? PublishedFiles.Unrestricted;

    /// <summary>
    /// The CA's addresses. A CA that never had any is given its first ones here when the operator may operate it;
    /// someone who may only look is shown what those would be, and nothing is stored.
    /// </summary>
    public async Task<CaAddressesView?> GetAsync(int caId, CancellationToken ct = default)
    {
        var identity = await operatorContext.DemandAsync(Permission.View);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var ca = await db.CaCertificates.FindAsync([caId], ct);
        if (ca == null)
            return null;

        if (identity.Has(Permission.Operate))
            await CaAddresses.EnsureFilledAsync(db, ca, ct);
        var set = await CaAddresses.OfAsync(db, caId, ct);
        if (set.Entries.Count == 0 && ca.AddressesSetAt == null)
            set = new CaAddressSet(await CaAddresses.ProposeAsync(db, ca, ct));
        var sites = await db.TrustDomainBaseUrls.AsNoTracking()
            .Where(bu => bu.TrustDomainId == ca.TrustDomainId)
            .OrderBy(bu => bu.SortOrder).ThenBy(bu => bu.Id)
            .Select(bu => new { bu.Url, bu.PublishingBasePath })
            .ToListAsync(ct);
        var publishingSites = sites.Where(s => !string.IsNullOrEmpty(s.PublishingBasePath)).Select(s => s.Url).ToList();
        var named = await PublishedLocations.IssuedAddressesAsync(db, caId, ct);
        var inUse = new Dictionary<CaAddressKind, HashSet<string>>
        {
            [CaAddressKind.Crl] = Normalized(named.Crl),
            [CaAddressKind.Certificate] = Normalized(named.Certificate),
        };

        return new CaAddressesView(ca.Id, ca.Name, sites.Count > 0, ca.ParentId != null,
            set.Entries.Select(e => new CaAddressView(e.Kind, e.Url, e.IsWritten,
                publishingSites.Any(site => PublishedLocations.IsUnder(site, e.Url)), inUse[e.Kind].Contains(e.Url))).ToList(),
            CaAddresses.Defaults(sites.Select(s => s.Url), ca.Name));
    }

    /// <summary>The default layout a new CA of this name would get in the trust domain.</summary>
    public async Task<List<CaAddressEntry>> DefaultsAsync(int trustDomainId, string caName, CancellationToken ct = default)
    {
        await operatorContext.DemandAsync(Permission.View);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return CaAddresses.Defaults(await CaAddresses.BaseUrlsAsync(db, trustDomainId, ct), caName);
    }

    /// <summary>
    /// Makes <paramref name="entries"/> the CA's addresses and puts its certificate and CRL at any of them Sigyll
    /// publishes to and that has no file yet. Certificates already issued keep the addresses they carry.
    /// </summary>
    public async Task<CaAddressSaveResult> SaveAsync(int caId, IEnumerable<CaAddressEntry> entries, CancellationToken ct = default)
    {
        var identity = await operatorContext.DemandAsync(Permission.Administer);

        var (checkedEntries, error) = CaAddresses.Check(entries);
        if (checkedEntries == null)
            return new CaAddressSaveResult(error);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var ca = await db.CaCertificates.FindAsync([caId], ct);
        if (ca == null)
            return new CaAddressSaveResult("The CA was not found.");

        var before = await CaAddresses.OfAsync(db, caId, ct);
        await CaAddresses.StoreAsync(db, ca, checkedEntries, ct);
        await audit.RecordAsync(identity, AuditActions.CaAddressesChanged, "CaCertificate", caId,
            $"Published addresses changed. Now: {CaAddresses.Describe(new CaAddressSet(checkedEntries))} Before: {CaAddresses.Describe(before)}",
            ct: ct);

        var publishProblem = await IssuerPublishing.EnsureAsync(db, _publishedFiles, ca, logger, ct: ct);
        return new CaAddressSaveResult(null, publishProblem);
    }

    /// <summary>
    /// Downloads each of the CA's published addresses the way a relying party would and says what is there: this
    /// CA's certificate or a CRL it signed, something else, nothing, or an address that is under no safe download
    /// URL and so is not asked. It reads only.
    /// </summary>
    public async Task<List<CaAddressCheck>> CheckPublishedAsync(int caId, CancellationToken ct = default)
    {
        await operatorContext.DemandAsync(Permission.View);
        if (downloader == null)
            throw new InvalidOperationException("No downloader is configured, so published addresses can't be checked.");

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var ca = await db.CaCertificates.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId, ct);
        if (ca == null)
            return [];

        var caCertificate = new X509CertificateParser().ReadCertificate(Encoding.UTF8.GetBytes(ca.X509CertificatePem));
        var checks = new List<CaAddressCheck>();
        foreach (var entry in (await CaAddresses.OfAsync(db, caId, ct)).Entries)
        {
            var download = await downloader.GetAsync(entry.Url, fresh: entry.Kind == CaAddressKind.Crl, ct);
            var (outcome, detail) = download.Status switch
            {
                SafeDownloadStatus.NotListed => (CaAddressOutcome.NotListed, download.FetchedFrom == null
                    ? "Not under a safe download URL, so it was not asked."
                    : download.Problem!),
                SafeDownloadStatus.NoAnswer => (CaAddressOutcome.NoAnswer, download.Problem!),
                _ => entry.Kind == CaAddressKind.Crl ? ReadAsCrl(download.Bytes!, caCertificate, PqcAlgorithms.IsPqc(ca.KeyAlgorithm)) : ReadAsCertificate(download.Bytes!, caCertificate),
            };
            if (download.Succeeded && download.FetchedFrom is { } from && !string.Equals(from.Scheme, new Uri(entry.Url).Scheme, StringComparison.Ordinal))
                detail += " Read over https.";
            checks.Add(new CaAddressCheck(entry.Kind, entry.Url, entry.IsWritten, outcome, detail));
        }

        return checks;
    }

    private static (CaAddressOutcome, string) ReadAsCertificate(byte[] bytes, BcX509Certificate ca)
    {
        BcX509Certificate? found;
        try
        {
            found = new X509CertificateParser().ReadCertificate(bytes);
        }
        catch (Exception ex) when (ex is Org.BouncyCastle.Security.Certificates.CertificateException or IOException or ArgumentException or InvalidCastException)
        {
            found = null;
        }

        if (found == null)
            return (CaAddressOutcome.SomethingElse, $"The file there ({bytes.Length:N0} bytes) is not a certificate.");
        return found.GetEncoded().AsSpan().SequenceEqual(ca.GetEncoded())
            ? (CaAddressOutcome.Right, "This CA's certificate is there.")
            : (CaAddressOutcome.SomethingElse,
                $"Another certificate is there: {found.SubjectDN}, serial {found.SerialNumber.ToString(16).ToUpperInvariant()}.");
    }

    private static (CaAddressOutcome, string) ReadAsCrl(byte[] bytes, BcX509Certificate ca, bool postQuantum)
    {
        X509Crl? crl;
        try
        {
            crl = new X509CrlParser().ReadCrl(bytes);
        }
        catch (Exception ex) when (ex is Org.BouncyCastle.Security.Certificates.CrlException or IOException or ArgumentException or InvalidCastException)
        {
            crl = null;
        }

        if (crl == null)
            return (CaAddressOutcome.SomethingElse, $"The file there ({bytes.Length:N0} bytes) is not a CRL.");

        var facts = crl.NextUpdate is { } next
            ? next.ToUniversalTime() < DateTime.UtcNow
                ? $" It lapsed on {next.ToUniversalTime():d MMM yyyy HH:mm} UTC."
                : $" Next update {next.ToUniversalTime():d MMM yyyy HH:mm} UTC."
            : string.Empty;
        try
        {
            crl.Verify(ca.GetPublicKey());
            return (CaAddressOutcome.Right, "A CRL this CA signed is there." + facts);
        }
        catch (Exception) when (postQuantum && crl.IssuerDN.Equivalent(ca.SubjectDN))
        {
            // No verifier here reads a post-quantum CRL signature; the issuer name is what can be compared.
            return (CaAddressOutcome.Right, "A CRL naming this CA as its issuer is there; its post-quantum signature was not checked." + facts);
        }
        catch (Exception)
        {
            return (CaAddressOutcome.SomethingElse, crl.IssuerDN.Equivalent(ca.SubjectDN)
                ? "A CRL naming this CA is there, but this CA's key did not sign it."
                : $"A CRL of another issuer is there: {crl.IssuerDN}.");
        }
    }

    /// <summary>
    /// Finds certificates in use whose CRL or issuer address differs from what their issuing CA writes now: end-entity
    /// certificates, and CA certificates signed by another CA here. It reads only. Expired, revoked and archived
    /// certificates are left out, and so is a CA with no written address of the kind in question.
    /// </summary>
    public async Task<AddressMismatchReport> FindMismatchesAsync(CancellationToken ct = default)
    {
        await operatorContext.DemandAsync(Permission.View);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var now = DateTime.UtcNow;
        var written = (await db.CaPublishedAddresses.AsNoTracking().Where(a => a.IsWritten)
                .OrderBy(a => a.SortOrder).ThenBy(a => a.Id)
                .Select(a => new { a.CaCertificateId, a.Kind, a.Url }).ToListAsync(ct))
            .GroupBy(a => a.CaCertificateId)
            .ToDictionary(g => g.Key, g => new CaAddressSet(g.Select(a => new CaAddressEntry(a.Kind, a.Url, true)).ToList()));

        var issued = await db.IssuedCertificates.AsNoTracking()
            .Where(c => !c.IsArchived && !c.IsRevoked && c.NotAfter > now)
            .OrderBy(c => c.IssuingCaCertificate.TrustDomain.Name).ThenBy(c => c.Name).ThenBy(c => c.Id)
            .Select(c => new Row(false, c.Id, c.IssuingCaCertificate.TrustDomainId, c.IssuingCaCertificate.TrustDomain.Name,
                c.IssuingCaCertificateId, c.IssuingCaCertificate.Name, c.Name, c.SerialNumber, c.NotAfter, c.X509CertificatePem, false))
            .ToListAsync(ct);
        var cas = await db.CaCertificates.AsNoTracking()
            .Where(c => c.ParentId != null && !c.IsArchived && !c.IsRevoked && c.NotAfter > now)
            .OrderBy(c => c.TrustDomain.Name).ThenBy(c => c.Name).ThenBy(c => c.Id)
            .Select(c => new Row(true, c.Id, c.TrustDomainId, c.TrustDomain.Name, c.ParentId!.Value, c.Parent!.Name, c.Name,
                c.SerialNumber, c.NotAfter, c.X509CertificatePem,
                c.EncryptedPfxBytes != null && c.Parent.EncryptedPfxBytes != null && !c.TrustDomain.RequireHardwareKeys))
            .ToListAsync(ct);

        var mismatches = new List<AddressMismatch>();
        foreach (var row in cas.Concat(issued))
        {
            if (!written.TryGetValue(row.IssuingCaId, out var set))
                continue;

            PublishedLocations.Addresses carried;
            try
            {
                using var certificate = X509Certificate2.CreateFromPem(row.Pem);
                carried = PublishedLocations.Read(certificate);
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException or InvalidOperationException)
            {
                continue;
            }

            var caCrl = set.Written(CaAddressKind.Crl);
            var caCertificate = set.Written(CaAddressKind.Certificate);
            if (Differs(carried.Crl, caCrl) || Differs(carried.Certificate, caCertificate))
                mismatches.Add(new AddressMismatch(row.IsCa, row.Id, row.TrustDomainId, row.TrustDomain, row.IssuingCaId,
                    row.IssuingCa, row.Name, row.SerialNumber, row.NotAfter, carried.Crl, carried.Certificate, caCrl,
                    caCertificate, row.CanResign));
        }

        return new AddressMismatchReport(cas.Count + issued.Count, mismatches);

        // A certificate that carries no address of a kind, or a CA that writes none, is not a difference of address.
        static bool Differs(IReadOnlyList<string> carried, IReadOnlyList<string> caWrites) =>
            carried.Count > 0 && caWrites.Count > 0 && !Normalized(carried).SetEquals(caWrites);
    }

    private static HashSet<string> Normalized(IEnumerable<string> addresses) =>
        addresses.Select(a => CaAddresses.Normalize(a).Url ?? a).ToHashSet(StringComparer.Ordinal);

    private sealed record Row(
        bool IsCa, int Id, int TrustDomainId, string TrustDomain, int IssuingCaId, string IssuingCa, string Name,
        string SerialNumber, DateTime NotAfter, string Pem, bool CanResign);
}
