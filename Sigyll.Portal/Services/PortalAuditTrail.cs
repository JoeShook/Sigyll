#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Services;

/// <summary>The actions the portal's audit trail records. Stored as text: never rename one, add a new code instead.</summary>
public static class PortalAuditActions
{
    public const string SignedIn = "user.signed-in";
    public const string SignInFailed = "user.sign-in-failed";
    public const string LockedOut = "user.locked-out";
    public const string SignedOut = "user.signed-out";
    /// <summary>A session that ended without the person signing out: idle, or at its time limit.</summary>
    public const string SessionEnded = "user.session-ended";
    public const string SecurityChanged = "user.security-changed";
    public const string ExchangePurposeAuthorized = "organization.exchange-purpose-authorized";
    public const string ExchangePurposeWithdrawn = "organization.exchange-purpose-withdrawn";
    public const string CertificatesRevokedByExchangePurpose = "certificate.bulk-revoked";
    public const string AcmeExternalAccountKeyCreated = "acme.external-account-key-created";
    public const string AcmeExternalAccountKeyRevoked = "acme.external-account-key-revoked";
    public const string AcmeAccountCreated = "acme.account-created";
    public const string AcmeAccountDeactivated = "acme.account-deactivated";
    public const string AcmeCertificateIssued = "acme.certificate-issued";
    /// <summary>An order that was not taken, or was finalized and not issued, with the reason the client is not told.</summary>
    public const string AcmeCertificateRefused = "acme.certificate-refused";
    public const string ApiClientRegistered = "api-client.registered";
    public const string ApiClientKeyAdded = "api-client.key-added";
    public const string ApiClientKeyRemoved = "api-client.key-removed";
    public const string ApiClientApproved = "api-client.approved";
    public const string ApiClientSuspended = "api-client.suspended";
    public const string SignInProviderSaved = "sign-in-provider.saved";
    public const string SignInProviderKeyMade = "sign-in-provider.key-made";
    public const string SignInProviderKeyInUse = "sign-in-provider.key-in-use";
    public const string SignInProviderKeyRemoved = "sign-in-provider.key-removed";
    public const string CaCallKeyMade = "ca-call-key.made";
    public const string CaCallKeyInUse = "ca-call-key.in-use";
    public const string CaCallKeyRemoved = "ca-call-key.removed";
    public const string StaffRoleGranted = "staff.role-granted";
    public const string StaffRoleRemoved = "staff.role-removed";
    public const string ApiClientGrantAdded = "api-client.grant-added";
    public const string ApiClientGrantRemoved = "api-client.grant-removed";
    public const string ApiClientNameRuleChanged = "api-client.name-rule-changed";
    public const string ApiClientOrganizationChanged = "api-client.organization-changed";
    public const string ApiClientLimitsChanged = "api-client.limits-changed";
    public const string ApiCertificateIssued = "api-client.certificate-issued";
    public const string ApiCertificateRevoked = "api-client.certificate-revoked";
    public const string ApiCertificateRenewed = "api-client.certificate-renewed";
    public const string ApiClientRecipeGranted = "api-client.recipe-granted";
    public const string ApiClientRecipeRemoved = "api-client.recipe-removed";
    public const string ApiRecipeRun = "api-client.recipe-run";
    public const string OrganizationCreated = "organization.created";
    public const string OrganizationEnabled = "organization.enabled";
    public const string OrganizationDisabled = "organization.disabled";
    public const string OrganizationTrustDomainAuthorized = "organization.trust-domain-authorized";
    public const string OrganizationTrustDomainWithdrawn = "organization.trust-domain-withdrawn";
    public const string OrganizationMemberAdded = "organization.member-added";
    public const string OrganizationMemberRemoved = "organization.member-removed";
    public const string OrganizationDomainAdded = "organization.domain-added";
    public const string OrganizationDomainRemoved = "organization.domain-removed";
}

/// <summary>
/// The portal's append-only audit trail. Each event is saved in its own database context, so a record never carries
/// along unsaved changes from the request's context.
/// </summary>
public sealed class PortalAuditTrail(DbContextOptions<PortalDbContext> options)
{
    /// <summary>Adds an event. Throws if it can't be stored.</summary>
    public async Task RecordAsync(string actor, string action, string? account, string? detail, bool succeeded = true)
    {
        await using var db = new PortalDbContext(options);
        db.AuditEvents.Add(new AuditEvent
        {
            Actor = Truncate(actor)!,
            Action = action,
            Succeeded = succeeded,
            Account = Truncate(account),
            Detail = detail,
        });
        await db.SaveChangesAsync();
    }

    private static string? Truncate(string? value) => value is { Length: > 256 } ? value[..256] : value;
}
