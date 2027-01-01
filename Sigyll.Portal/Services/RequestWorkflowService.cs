#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Services.Staff;

namespace Sigyll.Portal.Services;

/// <summary>
/// Orchestrates a certificate request end-to-end: submit → classification policy →
/// (http-01 domain validation + auto-issue) or (human RA approval) → issuance via the CA core.
/// Every transition is recorded as a <see cref="RequestEvent"/>. The CA signs; the portal never
/// holds key material.
/// </summary>
public class RequestWorkflowService(
    PortalDbContext db,
    CatalogService catalog,
    IssuancePolicyService policy,
    DomainValidationService dv,
    CaApiClient ca,
    ExchangePurposeService exchangePurposes,
    StaffAuthority authority,
    ILogger<RequestWorkflowService> logger)
{
    private const string OnlyStaff = "Only portal staff decide on requests.";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>
    /// What the CA will refuse about these names whoever approves the request, or null: in a trust domain that
    /// follows TEFCA, a code TEFCA does not list, or a client certificate with no exchange purpose. The CA decides
    /// by the same words (<see cref="TefcaNames"/>) and has the last word. A purpose the organization is not yet
    /// authorized for is not this: staff can authorize it, so that request is taken and flagged.
    /// </summary>
    public static string? WhatTefcaRefuses(CatalogTrustDomain trustDomain, CatalogProfile profile, IEnumerable<ApiSanEntry> sans)
    {
        if (trustDomain.TefcaSettings() is not { } tefca) return null;
        var uris = sans.Where(s => string.Equals(s.Type, "Uri", StringComparison.OrdinalIgnoreCase))
            .Select(s => s.Value?.Trim()).ToList();
        return TefcaNames.Unlisted(uris, tefca)
            ?? (string.Equals(profile.CertificateType, "EndEntityClient", StringComparison.OrdinalIgnoreCase)
                ? TefcaNames.Missing(uris, tefca)
                : null);
    }

    /// <summary>Submits a new request, runs policy, and routes it to validation or the RA queue.</summary>
    public async Task<CertificateRequest> SubmitAsync(
        string requesterId,
        int? organizationId,
        string trustDomainId,
        string profileId,
        List<ApiSanEntry> sans,
        string csrPem,
        CancellationToken ct = default)
    {
        // The request page offers only these pairs; a request for another would wait for a certificate the CA refuses.
        if ((await catalog.GetCatalogAsync(ct)).FindById(trustDomainId, profileId) is not var (trustDomain, profile))
            throw new InvalidOperationException("That kind of certificate is not offered in that trust domain.");

        // A requester in exactly one enabled organization requests for it: the subscriber whose exchange purpose
        // authorizations apply and whose certificates a bulk revocation finds.
        organizationId ??= await SoleOrganizationAsync(requesterId, ct);

        // The subject is read here from the CSR that is stored, never taken from the page: what the RA is shown is
        // what the CSR says. A CSR that cannot be read is refused now, not when the CA is asked.
        CsrParser.ParsedCsr parsedCsr;
        try
        {
            parsedCsr = CsrParser.Parse(csrPem);
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or System.Formats.Asn1.AsnContentException
            or ArgumentException or FormatException or NotSupportedException)
        {
            // Shown to the person as it is, with the same words the page's own reading of the CSR uses.
            throw new InvalidOperationException($"The CSR could not be read: {ex.Message}", ex);
        }
        var subjectDn = parsedCsr.SubjectDn;

        // Kept as the certificate will carry them, so every check and the RA read the same names.
        sans = [.. sans.Select(s => new ApiSanEntry { Type = s.Type, Value = s.Value?.Trim() ?? string.Empty })];

        // A DNS name becomes the address the domain check fetches, and the CA refuses one that is no host name.
        if (sans.Where(s => string.Equals(s.Type, "Dns", StringComparison.OrdinalIgnoreCase))
                .Select(s => DomainValidationService.NameProblem(s.Value)).FirstOrDefault(p => p is not null) is { } badName)
            throw new InvalidOperationException(badName);

        // Said now, to the person who can put it right, and not after a reviewer approved a request the CA refuses.
        if (WhatTefcaRefuses(trustDomain, profile, sans) is { } refused)
            throw new InvalidOperationException(refused);

        var request = new CertificateRequest
        {
            RequesterId = requesterId,
            OrganizationId = organizationId,
            TrustDomainId = trustDomain.Id,
            ProfileId = profile.Id,
            TrustDomainName = trustDomain.Name,
            ProfileName = profile.Name,
            SubjectDn = subjectDn,
            RequestedSansJson = JsonSerializer.Serialize(sans, Json),
            CsrPem = csrPem,
            Status = RequestStatus.Submitted,
            SubmittedAt = DateTime.UtcNow,
        };
        db.CertificateRequests.Add(request);
        await db.SaveChangesAsync(ct);
        AddEvent(request, requesterId, "Submitted", $"{profile.Name} under {trustDomain.Name}");

        // Classify.
        var authorized = await db.Organizations.Where(o => o.Memberships.Any(m => m.UserId == requesterId))
            .AnyAuthorizedForAsync(trustDomain.Id!, ct);
        var decision = policy.Evaluate(profile, sans, authorized, parsedCsr.SubjectCommonNameOnly, parsedCsr.SubjectIsEmpty);
        request.PolicyDecision = decision.Kind;
        request.PolicyReason = decision.Reason;
        request.ValidationMethod = decision.ValidationMethod;
        request.Status = RequestStatus.PolicyEvaluated;
        AddEvent(request, "system", "PolicyEvaluated", $"{decision.Kind}: {decision.Reason}");

        // In a trust domain that adopted TEFCA: flag SANs carrying an exchange purpose the subscriber is not
        // authorized for, or conflicting exchange purposes; RA approval is blocked while either remains (see
        // ApproveAsync). Anywhere else a name carries no exchange purpose and nothing is flagged.
        var sanCheck = ExchangePurposeService.Check(
            sans, await exchangePurposes.AuthorizedCodesAsync(organizationId, ct), trustDomain.TefcaSettings());
        if (!sanCheck.Passes)
        {
            var flag = sanCheck.Describe();
            request.PolicyReason = $"{request.PolicyReason} {flag}";
            AddEvent(request, "system", "ExchangePurposeFlagged", flag);
        }

        switch (decision.Kind)
        {
            case PolicyDecisionKind.AutoIssue:
                foreach (var dns in sans.Where(s => string.Equals(s.Type, "Dns", StringComparison.OrdinalIgnoreCase)))
                    request.Challenges.Add(dv.CreateChallenge(dns.Value));
                request.Status = RequestStatus.PendingValidation;
                AddEvent(request, "system", "ValidationRequested",
                    $"http-01 for: {string.Join(", ", request.Challenges.Select(c => c.Identifier))}");
                break;

            case PolicyDecisionKind.RequiresRaApproval:
                request.Status = RequestStatus.PendingRaApproval;
                AddEvent(request, "system", "QueuedForRa", decision.Reason);
                break;

            case PolicyDecisionKind.Denied:
                request.Status = RequestStatus.Rejected;
                request.FailureReason = decision.Reason;
                AddEvent(request, "system", "Denied", decision.Reason);
                break;
        }

        request.UpdatedAt = DateTime.UtcNow;
        await db.SaveChangesAsync(ct);
        return request;
    }

    /// <summary>
    /// Verifies all http-01 challenges for an auto-issue request and, when all pass, issues. Only the person who sent
    /// the request can ask; to anyone else it is not there. Asked twice at once, it issues once.
    /// </summary>
    public async Task<CertificateRequest> VerifyAndIssueAsync(int requestId, string requesterId, CancellationToken ct = default)
    {
        var request = await LoadAsync(requestId, ct);
        if (request.RequesterId != requesterId)
            throw NotFound(requestId);
        if (request.Status is not (RequestStatus.PendingValidation or RequestStatus.Validated))
            return request;

        // A name proven a while ago may have another owner now, so it is proven again.
        foreach (var challenge in request.Challenges.Where(c => !DomainValidationService.IsProven(c, DateTime.UtcNow)))
            await dv.VerifyAsync(challenge, ct);
        await db.SaveChangesAsync(ct);

        if (request.Challenges.Any(c => c.Status != DomainValidationStatus.Valid))
        {
            AddEvent(request, requesterId, "ValidationPending", "One or more identifiers not yet validated.");
            await db.SaveChangesAsync(ct);
            return request;
        }

        var claimed = await db.CertificateRequests
            .Where(r => r.Id == requestId && (r.Status == RequestStatus.PendingValidation || r.Status == RequestStatus.Validated))
            .ExecuteUpdateAsync(set => set.SetProperty(r => r.Status, RequestStatus.Issuing), ct);
        await RefreshAsync(request, ct);
        if (claimed != 1)
            return request;

        AddEvent(request, requesterId, "Validated", "All identifiers validated via http-01.");
        var validated = request.Challenges.Select(c => c.Identifier).ToList();
        await IssueAsync(request, validated, raApprovalRef: null, requesterId, ct);
        return request;
    }

    /// <summary>
    /// RA approves a request and issues it (RA approval authorizes non-validated identifiers). A request someone
    /// else decided first is left as they decided it, and returned.
    /// </summary>
    public async Task<CertificateRequest> ApproveAsync(ClaimsPrincipal staff, int requestId, string reason, CancellationToken ct = default)
    {
        var raUserId = (await authority.DemandStaffAsync(staff, OnlyStaff, ct)).UserId;
        var request = await LoadAsync(requestId, ct);
        if (request.Status != RequestStatus.PendingRaApproval)
            return request;

        // In a trust domain that adopted TEFCA: blocked while any SAN carries an exchange purpose the subscriber is
        // not authorized for, or conflicting exchange purposes. The request stays in the queue so it can be
        // approved once the authorization is recorded, or rejected.
        var sanCheck = await exchangePurposes.CheckRequestAsync(request, ct);
        if (!sanCheck.Passes)
        {
            AddEvent(request, $"ra:{raUserId}", "ApprovalBlocked", sanCheck.Describe());
            request.UpdatedAt = DateTime.UtcNow;
            await db.SaveChangesAsync(ct);
            return request;
        }

        var decidedAt = DateTime.UtcNow;
        var approvalRef = $"ra:{raUserId}:{decidedAt:O}";
        var staffNow = StaffAuthority.StaffIds(db);
        var claimed = await db.CertificateRequests
            .Where(r => r.Id == requestId && r.Status == RequestStatus.PendingRaApproval && staffNow.Contains(raUserId))
            .ExecuteUpdateAsync(set => set
                .SetProperty(r => r.Status, RequestStatus.Approved)
                .SetProperty(r => r.RaApproverId, raUserId)
                .SetProperty(r => r.RaReason, reason)
                .SetProperty(r => r.RaDecisionAt, decidedAt)
                .SetProperty(r => r.RaApprovalRef, approvalRef), ct);
        await RefreshAsync(request, ct);
        if (claimed != 1)
        {
            // Someone else decided it first, or the role was taken away since the check above.
            await authority.DemandStaffAsync(staff, OnlyStaff, ct);
            return request;
        }
        AddEvent(request, $"ra:{raUserId}", "Approved", reason);

        var validated = request.Challenges
            .Where(c => c.Status == DomainValidationStatus.Valid)
            .Select(c => c.Identifier)
            .ToList();
        await IssueAsync(request, validated, request.RaApprovalRef, $"ra:{raUserId}", ct);
        return request;
    }

    /// <summary>RA rejects a request. One someone else decided first is left as they decided it, and returned.</summary>
    public async Task<CertificateRequest> RejectAsync(ClaimsPrincipal staff, int requestId, string reason, CancellationToken ct = default)
    {
        var raUserId = (await authority.DemandStaffAsync(staff, OnlyStaff, ct)).UserId;
        var request = await LoadAsync(requestId, ct);
        if (request.Status != RequestStatus.PendingRaApproval)
            return request;

        var decidedAt = DateTime.UtcNow;
        var staffNow = StaffAuthority.StaffIds(db);
        var claimed = await db.CertificateRequests
            .Where(r => r.Id == requestId && r.Status == RequestStatus.PendingRaApproval && staffNow.Contains(raUserId))
            .ExecuteUpdateAsync(set => set
                .SetProperty(r => r.Status, RequestStatus.Rejected)
                .SetProperty(r => r.RaApproverId, raUserId)
                .SetProperty(r => r.RaReason, reason)
                .SetProperty(r => r.RaDecisionAt, decidedAt)
                .SetProperty(r => r.FailureReason, reason)
                .SetProperty(r => r.UpdatedAt, decidedAt), ct);
        await RefreshAsync(request, ct);
        if (claimed != 1)
        {
            // Someone else decided it first, or the role was taken away since the check above.
            await authority.DemandStaffAsync(staff, OnlyStaff, ct);
            return request;
        }
        AddEvent(request, $"ra:{raUserId}", "Rejected", reason);
        await db.SaveChangesAsync(ct);
        return request;
    }

    /// <summary>What a request says when the call to the CA failed; the cause is in the portal's log.</summary>
    public const string CaNotReached =
        "The certificate authority could not be reached, so nothing was issued. The portal's log has the cause.";

    private async Task IssueAsync(
        CertificateRequest request, List<string> validatedIdentifiers, string? raApprovalRef, string actor, CancellationToken ct)
    {
        request.Status = RequestStatus.Issuing;
        AddEvent(request, actor, "Issuing", "Submitting CSR to the CA core.");
        await db.SaveChangesAsync(ct);

        var sans = JsonSerializer.Deserialize<List<ApiSanEntry>>(request.RequestedSansJson ?? "[]", Json) ?? [];
        var apiRequest = new IssuanceApiRequest
        {
            CsrPem = request.CsrPem,
            // A request from before ids whose names the CA no longer has holds no id, and the CA refuses it.
            ProfileId = request.ProfileId,
            TrustDomainId = request.TrustDomainId,
            Route = IssuanceApiRoutes.Request,
            RequesterRef = request.RequesterId,
            RaApprovalRef = raApprovalRef,
            // The subject the RA was shown; the CA refuses the CSR if its subject is another.
            ApprovedSubject = raApprovalRef is null ? null : request.SubjectDn,
            ValidatedIdentifiers = validatedIdentifiers,
            RequestedSans = sans,
            // The CA re-checks every exchange purpose a SAN carries against this list.
            AuthorizedExchangePurposes = (await exchangePurposes.AuthorizedCodesAsync(request.OrganizationId, ct))
                .Order(StringComparer.Ordinal).ToList(),
            OrganizationId = await db.OrganizationPublicIdAsync(request.OrganizationId, ct),
            Origin = await db.OrderOriginAsync(request.RequesterId, request.OrganizationId, clientName: null, ct),
        };

        IssuanceApiResult result;
        try
        {
            result = await ca.IssueAsync(apiRequest, ct);
        }
        catch (Exception ex)
        {
            // The requester reads the reason on the request's page; the error itself can name the CA's address.
            logger.LogError(ex, "CA issuance call failed for request {Id}", request.Id);
            result = IssuanceApiResult.Failure(CaNotReached);
        }

        if (result.Success)
        {
            request.Status = RequestStatus.Issued;
            request.SerialNumber = result.SerialNumber;
            request.Thumbprint = result.Thumbprint;
            request.CertificatePem = result.CertificatePem;
            request.ChainPem = result.ChainPem;
            request.IssuedAt = DateTime.UtcNow;
            AddEvent(request, actor, "Issued", $"Serial {result.SerialNumber}");
        }
        else
        {
            request.Status = RequestStatus.Failed;
            request.FailureReason = result.Error;
            AddEvent(request, actor, "Failed", result.Error ?? "Unknown error");
        }

        request.UpdatedAt = DateTime.UtcNow;
        await db.SaveChangesAsync(ct);
    }

    /// <summary>The requester's organization when they belong to exactly one enabled organization; otherwise null.</summary>
    private async Task<int?> SoleOrganizationAsync(string requesterId, CancellationToken ct)
    {
        var orgIds = await db.OrganizationMemberships
            .Where(m => m.UserId == requesterId && m.Organization.Enabled)
            .Select(m => m.OrganizationId)
            .Distinct()
            .Take(2)
            .ToListAsync(ct);
        return orgIds.Count == 1 ? orgIds[0] : null;
    }

    /// <summary>
    /// The request as the database has it now. A page keeps one context for as long as it is open, and a query
    /// alone would give back what that context read earlier.
    /// </summary>
    private async Task<CertificateRequest> LoadAsync(int requestId, CancellationToken ct)
    {
        var request = await db.CertificateRequests
            .Include(r => r.Challenges)
            .FirstOrDefaultAsync(r => r.Id == requestId, ct) ?? throw NotFound(requestId);
        await RefreshAsync(request, ct);
        return request;
    }

    private async Task RefreshAsync(CertificateRequest request, CancellationToken ct)
    {
        await db.Entry(request).ReloadAsync(ct);
        foreach (var challenge in request.Challenges)
            await db.Entry(challenge).ReloadAsync(ct);
    }

    private static InvalidOperationException NotFound(int requestId) => new($"Request {requestId} not found.");

    private static void AddEvent(CertificateRequest request, string actor, string type, string? detail) =>
        request.Events.Add(new RequestEvent { Actor = actor, EventType = type, Detail = detail });
}
