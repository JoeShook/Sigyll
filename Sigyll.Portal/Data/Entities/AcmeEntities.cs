#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Portal.Data.Entities;

/// <summary>
/// An External Account Binding credential (RFC 8555 section 7.3.4): a key identifier and a MAC key handed to a
/// vetted portal account, which an ACME client presents once to tie its new ACME account to that portal account.
/// </summary>
public class AcmeExternalAccountKey
{
    public int Id { get; set; }

    /// <summary>The public key identifier the client sends as the binding's <c>kid</c>.</summary>
    public string KeyId { get; set; } = string.Empty;

    /// <summary>The MAC key, protected with the portal's data protection keys. Cleared once the credential is bound
    /// or revoked.</summary>
    public string? ProtectedMacKey { get; set; }

    /// <summary>The portal account (Identity user id) the credential belongs to.</summary>
    public string UserId { get; set; } = string.Empty;

    /// <summary>The organization the credential acts for, when it is not a personal one.</summary>
    public int? OrganizationId { get; set; }
    public Organization? Organization { get; set; }

    /// <summary>The RA or portal admin account that created the credential.</summary>
    public string CreatedBy { get; set; } = string.Empty;
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    /// <summary>After this time an unbound credential can no longer be bound.</summary>
    public DateTime ExpiresAt { get; set; }

    /// <summary>When an ACME account was bound with it. A credential binds one account.</summary>
    public DateTime? BoundAt { get; set; }

    /// <summary>When it was revoked. The ACME account bound with it can no longer order or finalize.</summary>
    public DateTime? RevokedAt { get; set; }
}

/// <summary>An ACME account (RFC 8555 section 7.1.2): a client's public key and what it is bound to.</summary>
public class AcmeAccount
{
    public Guid Id { get; set; }

    /// <summary>RFC 7638 SHA-256 thumbprint of the account key, base64url. One account per key.</summary>
    public string KeyThumbprint { get; set; } = string.Empty;

    /// <summary>The account's public key as a JWK with only its required members.</summary>
    public string KeyJson { get; set; } = string.Empty;

    public AcmeAccountStatus Status { get; set; } = AcmeAccountStatus.Valid;

    /// <summary>The contact URLs the client gave, as a JSON array.</summary>
    public string? ContactsJson { get; set; }
    public bool TermsOfServiceAgreed { get; set; }

    /// <summary>The external account credential this account was bound with; null only for an account created while
    /// binding was not required.</summary>
    public int? ExternalAccountKeyId { get; set; }
    public AcmeExternalAccountKey? ExternalAccountKey { get; set; }

    /// <summary>The binding object the client sent, kept as proof and returned in the account object.</summary>
    public string? ExternalAccountBindingJson { get; set; }

    /// <summary>The portal account behind this ACME account (copied from the credential).</summary>
    public string? UserId { get; set; }

    /// <summary>The organization this ACME account acts for (copied from the credential).</summary>
    public int? OrganizationId { get; set; }

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime? DeactivatedAt { get; set; }
}

public enum AcmeAccountStatus
{
    Valid = 0,
    Deactivated = 1,
    Revoked = 2,
}

/// <summary>An ACME order (RFC 8555 section 7.1.3): a request for one certificate covering a set of DNS names.</summary>
public class AcmeOrder
{
    public Guid Id { get; set; }

    public Guid AccountId { get; set; }
    public AcmeAccount Account { get; set; } = null!;

    public AcmeOrderStatus Status { get; set; } = AcmeOrderStatus.Pending;

    /// <summary>The DNS names ordered, lower case, as a JSON array of strings.</summary>
    public string IdentifiersJson { get; set; } = "[]";

    /// <summary>The trust domain and the certificate profile the order will be issued under, by the ids the CA gives
    /// them, fixed when it was created. Null only on an order from before ids whose name the CA no longer has.</summary>
    public string? TrustDomainId { get; set; }
    public string? ProfileId { get; set; }

    /// <summary>What the two were called when the order was placed. For people to read; nothing is looked up by them.</summary>
    public string ProfileName { get; set; } = string.Empty;
    public string TrustDomainName { get; set; } = string.Empty;

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    /// <summary>A pending or ready order becomes invalid after this time.</summary>
    public DateTime ExpiresAt { get; set; }

    /// <summary>When finalization began; a processing order that never finishes is failed from this.</summary>
    public DateTime? ProcessingStartedAt { get; set; }

    /// <summary>The problem document that made the order invalid.</summary>
    public string? ErrorJson { get; set; }

    /// <summary>The issued certificate followed by its issuing CA certificates, PEM.</summary>
    public string? CertificatePem { get; set; }
    public string? SerialNumber { get; set; }
    public DateTime? IssuedAt { get; set; }

    public ICollection<AcmeAuthorization> Authorizations { get; set; } = new List<AcmeAuthorization>();
}

public enum AcmeOrderStatus
{
    Pending = 0,
    Ready = 1,
    Processing = 2,
    Valid = 3,
    Invalid = 4,
}

/// <summary>An ACME authorization (RFC 8555 section 7.1.4): the account's right to one DNS name, for one order.</summary>
public class AcmeAuthorization
{
    public Guid Id { get; set; }

    public Guid OrderId { get; set; }
    public AcmeOrder Order { get; set; } = null!;

    /// <summary>The DNS name, lower case.</summary>
    public string Identifier { get; set; } = string.Empty;

    public AcmeAuthorizationStatus Status { get; set; } = AcmeAuthorizationStatus.Pending;
    public DateTime ExpiresAt { get; set; }

    public ICollection<AcmeChallenge> Challenges { get; set; } = new List<AcmeChallenge>();
}

public enum AcmeAuthorizationStatus
{
    Pending = 0,
    Valid = 1,
    Invalid = 2,
    Deactivated = 3,
    Expired = 4,
    Revoked = 5,
}

/// <summary>An ACME challenge (RFC 8555 section 8): one way to prove control of an authorization's DNS name.</summary>
public class AcmeChallenge
{
    public Guid Id { get; set; }

    public Guid AuthorizationId { get; set; }
    public AcmeAuthorization Authorization { get; set; } = null!;

    /// <summary>The challenge type, such as <c>http-01</c>.</summary>
    public string Type { get; set; } = string.Empty;

    /// <summary>The random token the client combines with its account key thumbprint.</summary>
    public string Token { get; set; } = string.Empty;

    public AcmeChallengeStatus Status { get; set; } = AcmeChallengeStatus.Pending;

    /// <summary>When the current validation attempt began.</summary>
    public DateTime? ProcessingStartedAt { get; set; }
    public DateTime? ValidatedAt { get; set; }

    /// <summary>The problem document from a failed validation.</summary>
    public string? ErrorJson { get; set; }
}

public enum AcmeChallengeStatus
{
    Pending = 0,
    Processing = 1,
    Valid = 2,
    Invalid = 3,
}

/// <summary>An anti-replay nonce that has been handed out and not yet used (RFC 8555 section 6.5).</summary>
public class AcmeNonce
{
    /// <summary>The nonce, base64url.</summary>
    public string Value { get; set; } = string.Empty;
    public DateTime ExpiresAt { get; set; }
}
