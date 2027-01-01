#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Issuance;
using Sigyll.Common.Services.Pqc;
using Sigyll.Common.ViewModels;
using Sigyll.Contracts;

namespace Sigyll.Common.Services;

/// <summary>
/// Issues a certificate for an API client of the portal (<see cref="ClientIssuanceApiRequest"/>). With a CSR the
/// client keeps its key. Without one, and only where the trust domain allows it
/// (<see cref="TrustDomain.ApiSoftwareP12"/>), the key is made here, used once to ask for the certificate, and
/// handed back with it as a P12 under the client's password; neither the key nor the P12 is kept. Either way the
/// certificate goes through the same CSR issuance as every other request from the portal, so the profile, the
/// trust domain's policies and the audit trail apply unchanged.
/// </summary>
public sealed class ClientIssuanceService(
    IDbContextFactory<SigyllDbContext> dbFactory,
    IOperatorContext operatorContext,
    CertificateIssuanceService issuance)
{
    public const int MaxSans = 50;

    /// <summary>
    /// Why a client authorized for these exchange purposes may not have the names in this trust domain on a
    /// certificate of this type, or null: what the issuance gate will say of them, asked before anything is made.
    /// Issues nothing.
    /// </summary>
    internal static Task<string?> NamesRefusalAsync(SigyllDbContext db, TrustDomain trustDomain, IEnumerable<SanEntry> names,
        IReadOnlyCollection<string> authorizedExchangePurposes, CertificateType type, CancellationToken ct = default) =>
        CertificateIssuanceService.ExchangePurposeRefusalAsync(
            db, trustDomain, names, new PurposeAuthority.Subscriber(authorizedExchangePurposes), type, ct);

    public Task<ClientIssuanceApiResult> IssueAsync(ClientIssuanceApiRequest request, CancellationToken ct = default) =>
        IssueAsync(request, window: null, untrustedIssuer: false, recipeId: null, ct);

    /// <summary>
    /// As <see cref="IssueAsync(ClientIssuanceApiRequest, CancellationToken)"/>, with the validity set outright
    /// when <paramref name="window"/> is given, and with the certificate signed by a CA made for it and thrown
    /// away when <paramref name="untrustedIssuer"/> is set (<see cref="CsrIssuanceRequest.UntrustedIssuer"/>).
    /// Only a recipe sets either (<see cref="Recipes.RecipeRunService"/>), and it says which recipe in
    /// <paramref name="recipeId"/>. Nothing a caller of the RA API sends reaches these, so a request can't ask
    /// for dates or an issuer of its own. The names are the client's either way, and are held to the same rules.
    /// </summary>
    internal async Task<ClientIssuanceApiResult> IssueAsync(
        ClientIssuanceApiRequest request, ValidityWindow? window, bool untrustedIssuer, string? recipeId, CancellationToken ct = default)
    {
        await operatorContext.DemandAsync(Permission.Operate, Permission.IssueFromRa);

        if (recipeId is null && (window is not null || untrustedIssuer))
            return ClientIssuanceApiResult.Failure("Only a recipe sets a certificate's dates or has it signed by a throwaway CA.");
        if (string.IsNullOrWhiteSpace(request.ClientRef))
            return ClientIssuanceApiResult.Failure("The order does not say which API client it is for (clientRef).");
        if (string.IsNullOrWhiteSpace(request.ClientId))
            return ClientIssuanceApiResult.Failure("The order does not say which API client it is for (clientId).");
        if (request.ClientId.Trim().Length > 64)
            return ClientIssuanceApiResult.Failure("The API client's id (clientId) is longer than 64 characters.");
        if (request.AuthorizedExchangePurposes is null)
            return ClientIssuanceApiResult.Failure(
                "The order does not say which exchange purposes the client is authorized for (authorizedExchangePurposes; an empty list for none).");
        if (RaOrganization.Problem(request.OrganizationId, request.AuthorizedExchangePurposes) is { } organizationProblem)
            return ClientIssuanceApiResult.Failure(organizationProblem);

        if (untrustedIssuer && !string.IsNullOrWhiteSpace(request.CsrPem))
            return ClientIssuanceApiResult.Failure("A certificate signed by a throwaway CA is made with a key made here, not from a CSR.");

        var wantsCsr = !string.IsNullOrWhiteSpace(request.CsrPem);
        var wantsKey = !string.IsNullOrWhiteSpace(request.KeyAlgorithm);
        if (wantsCsr == wantsKey)
            return ClientIssuanceApiResult.Failure("Send either a CSR, or a key algorithm with a P12 password, not both and not neither.");
        if (wantsCsr && !string.IsNullOrEmpty(request.P12Password))
            return ClientIssuanceApiResult.Failure("A P12 password goes with a key algorithm, not with a CSR.");
        if (wantsKey && string.IsNullOrEmpty(request.P12Password))
            return ClientIssuanceApiResult.Failure("A P12 password is required when Sigyll makes the key.");
        if (request.RequestedSans.Count == 0)
            return ClientIssuanceApiResult.Failure("At least one Subject Alternative Name is required.");
        if (request.RequestedSans.Count > MaxSans)
            return ClientIssuanceApiResult.Failure($"At most {MaxSans} Subject Alternative Names can be requested.");

        var sans = new List<SanEntry>();
        foreach (var san in request.RequestedSans)
        {
            if (ParseSanType(san.Type) is not { } type || string.IsNullOrWhiteSpace(san.Value))
                return ClientIssuanceApiResult.Failure(
                    $"Subject Alternative Name '{san.Type}:{san.Value}' is not understood. Types are uri, dns, email, ip and npi.");
            sans.Add(new SanEntry(type, san.Value));
        }

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var trustDomain = await TrustDomainNames.FindEnabledAsync(db, request.TrustDomainId, ct);
        if (trustDomain == null)
            return ClientIssuanceApiResult.Failure($"Unknown or disabled trust domain '{request.TrustDomainId}'.");

        var profile = await CertificateProfileNames.FindAsync(db, request.ProfileId, ct);
        if (profile == null || profile.CertificateType is CertificateType.RootCa or CertificateType.IntermediateCa)
            return ClientIssuanceApiResult.Failure($"Unknown profile '{request.ProfileId}'.");

        if (wantsKey && !trustDomain.ApiSoftwareP12)
            return new ClientIssuanceApiResult
            {
                Error = $"Trust domain '{trustDomain.Name}' does not make keys for API clients. Send a CSR.",
                Refused = true, NoServerMadeKeys = true,
            };

        // Said before a key is made; the issuance core holds a CSR's key to the same list.
        if (wantsKey && ProfileKeys.Normalize(request.KeyAlgorithm) is { } wantedKey
            && ProfileKeys.Refusal(profile, wantedKey) is { } keyNotAllowed)
            return ClientIssuanceApiResult.Failure(keyNotAllowed);

        if (request.ValidityDays is { } days && (days < 1 || days > profile.ValidityDays))
            return ClientIssuanceApiResult.Failure(
                $"validityDays must be between 1 and {profile.ValidityDays}, the profile's own.");

        // The CA an operator would have picked on the admin page (as for /api/ra/issue).
        var (issuingCa, noIssuer) = await OrderIssuer.ChooseAsync(db, trustDomain, ct);
        if (issuingCa == null)
            return ClientIssuanceApiResult.Failure(noIssuer!);

        string? subjectDn;
        try
        {
            subjectDn = BuildSubject(request.Subject, sans[0].Value);
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException)
        {
            return ClientIssuanceApiResult.Failure($"The subject is not valid: {ex.Message}");
        }

        var note = $"for API client {request.ClientRef}" +
            (string.IsNullOrWhiteSpace(request.RequesterRef) ? "" : $" (requester: {request.RequesterRef.Trim()})");
        var now = DateTimeOffset.UtcNow;
        var requester = string.IsNullOrWhiteSpace(request.RequesterRef)
            ? $"API client {request.ClientRef.Trim()}"
            : $"{request.RequesterRef.Trim()} through API client {request.ClientRef.Trim()}";
        var csrRequest = new CsrIssuanceRequest
        {
            Evidence = new IssuanceEvidence
            {
                Route = recipeId is not null ? IssuanceRoute.Recipe
                    : request.Renewal ? IssuanceRoute.ApiRenewal : IssuanceRoute.ApiOrder,
                Requester = requester,
                Names = new NameAuthority.StaffGrant(request.ClientRef),
                Purposes = new PurposeAuthority.Subscriber(request.AuthorizedExchangePurposes),
            },
            IssuingCaCertificateId = issuingCa.Id,
            ProfileId = profile.Id,
            TrustDomainId = trustDomain.Id,
            SubjectAltNames = sans,
            NotBefore = window?.NotBefore ?? now,
            NotAfter = window?.NotAfter ?? (request.ValidityDays is { } validity ? now.AddDays(validity) : null),
            AuditNote = wantsKey ? $"{note}, with a key made by Sigyll and returned as a P12" : note,
            UntrustedIssuer = untrustedIssuer,
            ApiClientId = request.ClientId.Trim(),
            RaOrganizationId = request.OrganizationId,
            RaRequesterId = request.Origin?.RequesterId,
            RaRequestedFor = request.RequesterRef,
        };
        await RaParties.NoteAsync(db, request.Origin, request.OrganizationId, request.ClientId, ct);

        if (wantsCsr)
        {
            csrRequest.CsrPem = request.CsrPem!;
            // The client's subject fields win; without them the CSR's subject stands, and an empty one gets CN = first SAN.
            csrRequest.SubjectDnOverride = subjectDn ?? (CsrHasSubject(request.CsrPem!) ? null : DefaultSubject(sans[0].Value));
            return ToResult(await issuance.IssueCertificateFromCsrAsync(csrRequest), null);
        }

        if (ParseKeyAlgorithm(request.KeyAlgorithm!) is not var (algorithm, keySize))
            return ClientIssuanceApiResult.Failure(
                $"Unknown key algorithm '{request.KeyAlgorithm}'. Use one of: {string.Join(", ", ClientKeyAlgorithms.All)}.");

        CsrSigningKey key;
        try
        {
            key = CsrSigningKey.Generate(algorithm, keySize);
        }
        catch (Exception ex) when (ex is PlatformNotSupportedException or InvalidOperationException or ArgumentException)
        {
            return ClientIssuanceApiResult.Failure($"A {request.KeyAlgorithm} key cannot be made here: {ex.Message}");
        }

        using (key)
        {
            csrRequest.CsrPem = key
                .CreateRequest(new X500DistinguishedName(subjectDn ?? DefaultSubject(sans[0].Value)))
                .CreateSigningRequestPem();
            var issued = await issuance.IssueCertificateFromCsrAsync(csrRequest);
            if (!issued.Success)
                return ToResult(issued, null);

            using var certificate = X509Certificate2.CreateFromPem(issued.CertificatePem!);
            using var withKey = key.AttachPrivateKey(certificate);
            var chain = new X509Certificate2Collection();
            try
            {
                if (!string.IsNullOrWhiteSpace(issued.ChainPem))
                    chain.ImportFromPem(issued.ChainPem);
                // A throwaway CA's certificate is the whole chain and exists nowhere else, so it always goes in.
                var inP12 = chain.Where(c => untrustedIssuer || trustDomain.ApiP12IncludesRoot || !IsSelfIssued(c)).ToList();
                var p12 = Pkcs12Writer.Write(withKey, request.P12Password!, inP12);
                return ToResult(issued, Convert.ToBase64String(p12));
            }
            finally
            {
                foreach (var c in chain) c.Dispose();
            }
        }
    }

    private static ClientIssuanceApiResult ToResult(CsrIssuanceResult issued, string? p12)
    {
        if (!issued.Success)
        {
            var failure = ClientIssuanceApiResult.Failure(issued.Error ?? "Issuance failed.", refused: issued.Refused);
            failure.NameTypeNotListed = issued.RefusedByRule == IssuanceGate.NameTypesListedRule;
            return failure;
        }

        using var certificate = X509Certificate2.CreateFromPem(issued.CertificatePem!);
        return new ClientIssuanceApiResult
        {
            Success = true,
            CertificatePem = issued.CertificatePem,
            ChainPem = issued.ChainPem,
            SerialNumber = issued.SerialNumber,
            Thumbprint = issued.Thumbprint,
            Subject = certificate.Subject,
            KeyAlgorithm = DescribeKey(certificate),
            NotBefore = certificate.NotBefore.ToUniversalTime(),
            NotAfter = certificate.NotAfter.ToUniversalTime(),
            Pkcs12Base64 = p12,
        };
    }

    /// <summary>The certificate's key, named as in <see cref="ClientKeyAlgorithms.All"/> where it is one of them.</summary>
    private static string DescribeKey(X509Certificate2 certificate)
    {
        var (name, size) = PqcAlgorithms.DescribeCertificate(certificate);
        if (PqcAlgorithms.Canonicalize(name, size) is { } pqc) return pqc;
        return name.Equals("ECDSA", StringComparison.OrdinalIgnoreCase) ? $"ECDSA-P{size}" : $"{name}-{size}";
    }

    private static bool IsSelfIssued(X509Certificate2 certificate) =>
        certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData);

    private static bool CsrHasSubject(string csrPem)
    {
        try
        {
            // Only the subject is read here; the issuance that follows checks the request's signature.
            var csr = CertificateRequest.LoadSigningRequestPem(csrPem, HashAlgorithmName.SHA256,
                CertificateRequestLoadOptions.SkipSignatureValidation);
            return csr.SubjectName.RawData.Length > 2;   // more than an empty SEQUENCE
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            return true;   // unreadable: let issuance report it
        }
    }

    private static string DefaultSubject(string firstSan)
    {
        var builder = new X500DistinguishedNameBuilder();
        builder.AddCommonName(Truncate(firstSan, 64));
        return builder.Build().Name;
    }

    /// <summary>
    /// The X.500 name for the client's subject fields, in the usual order (common name first, country last); null when the client set none. A missing common name is the first SAN.
    /// </summary>
    internal static string? BuildSubject(ClientSubject? subject, string firstSan)
    {
        if (subject == null) return null;
        string?[] all = [subject.CommonName, subject.Organization, subject.OrganizationalUnit, subject.Locality,
            subject.StateOrProvince, subject.Country];
        if (all.All(string.IsNullOrWhiteSpace)) return null;

        // The builder writes the name the way it reads: first added is leftmost (innermost when encoded).
        var builder = new X500DistinguishedNameBuilder();
        builder.AddCommonName(Clean(subject.CommonName) is { } commonName
            ? Limit(commonName, 64, "commonName")
            : Truncate(firstSan, 64));
        if (Clean(subject.OrganizationalUnit) is { } unit) builder.AddOrganizationalUnitName(Limit(unit, 64, "organizationalUnit"));
        if (Clean(subject.Organization) is { } organization) builder.AddOrganizationName(Limit(organization, 64, "organization"));
        if (Clean(subject.Locality) is { } locality) builder.AddLocalityName(Limit(locality, 128, "locality"));
        if (Clean(subject.StateOrProvince) is { } state) builder.AddStateOrProvinceName(Limit(state, 128, "stateOrProvince"));
        if (Clean(subject.Country) is { } country)
        {
            if (country.Length != 2 || !country.All(char.IsAsciiLetter))
                throw new ArgumentException("country must be two letters.");
            builder.AddCountryOrRegion(country.ToUpperInvariant());
        }
        return builder.Build().Name;
    }

    private static string? Clean(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static string Limit(string value, int max, string field) =>
        value.Length <= max ? value : throw new ArgumentException($"{field} is longer than {max} characters.");

    private static string Truncate(string value, int max) => value.Length <= max ? value : value[..max];

    public static SanType? ParseSanType(string? type) => type?.Trim().ToLowerInvariant() switch
    {
        "uri" => SanType.Uri,
        "dns" => SanType.Dns,
        "email" => SanType.Email,
        "ip" or "ipaddress" => SanType.IpAddress,
        "npi" => SanType.Npi,
        _ => null,
    };

    internal static (string Algorithm, int KeySize)? ParseKeyAlgorithm(string value) => value.Trim().ToUpperInvariant() switch
    {
        "RSA-2048" => ("RSA", 2048),
        "RSA-3072" => ("RSA", 3072),
        "RSA-4096" => ("RSA", 4096),
        "ECDSA-P256" => ("ECDSA", 256),
        "ECDSA-P384" => ("ECDSA", 384),
        "ECDSA-P521" => ("ECDSA", 521),
        "ML-DSA-44" => ("ML-DSA-44", 0),
        "ML-DSA-65" => ("ML-DSA-65", 0),
        "ML-DSA-87" => ("ML-DSA-87", 0),
        _ => null,
    };
}

/// <summary>The dates a certificate is valid between, when they are not "from now, for the profile's days".</summary>
internal readonly record struct ValidityWindow(DateTimeOffset NotBefore, DateTimeOffset NotAfter);
