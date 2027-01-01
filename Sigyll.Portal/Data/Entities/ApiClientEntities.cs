#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Portal.Data.Entities;

/// <summary>Where an API client stands. Stored as a number: never renumber.</summary>
public enum ApiClientStatus
{
    /// <summary>Registered and waiting for staff to decide. It cannot get a token.</summary>
    Pending = 0,

    /// <summary>Staff approved it. It can get a token with one of its keys.</summary>
    Approved = 1,

    /// <summary>Staff stopped it. It cannot get a token and the tokens it holds stop working.</summary>
    Suspended = 2,
}

/// <summary>
/// An app that calls the portal's API on its own, without a person signing in each time. A portal account
/// registers it and uploads the app's public key; the app then proves itself to the token endpoint by signing
/// with the matching private key, which the portal never sees.
/// </summary>
public class ApiClient
{
    public int Id { get; set; }

    /// <summary>The identifier the app sends to the token endpoint. Made by the portal, never chosen by the owner.</summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>The owner's name for the app.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>The portal account (Identity user id) that registered the app and manages its keys.</summary>
    public string OwnerUserId { get; set; } = string.Empty;

    /// <summary>
    /// The organization the app acts for, or none. Its owner says which when registering the app, from the
    /// organizations they are a member of, and it is never changed afterwards: an app that should act for another
    /// is registered again. The app is authorized for the exchange purposes that organization is authorized for,
    /// and is given certificates only while <see cref="Services.ApiAccess.ApiClientOrganizationRule"/> holds.
    /// </summary>
    public int? OrganizationId { get; set; }
    public Organization? Organization { get; set; }

    public ApiClientStatus Status { get; set; } = ApiClientStatus.Pending;

    /// <summary>The staff account that last approved or suspended it, and when.</summary>
    public string? DecidedBy { get; set; }
    public DateTime? DecidedAt { get; set; }

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;

    public List<ApiClientKey> Keys { get; set; } = [];

    /// <summary>What it may ask for certificates from. Staff decide.</summary>
    public List<ApiClientGrant> Grants { get; set; } = [];

    /// <summary>The recipes it may run, each in one trust domain. Staff decide.</summary>
    public List<ApiClientRecipeGrant> RecipeGrants { get; set; } = [];

    /// <summary>
    /// The URI prefixes its names must sit under, one per line; null when staff set no such limit. Read and
    /// written through <see cref="Services.ApiAccess.ApiNameRule"/>.
    /// </summary>
    public string? UriPrefixes { get; set; }

    /// <summary>
    /// Requests for certificates the client may make in any hour, in place of the portal's default; 0 for no
    /// limit, null for the default. Set by a portal admin. Read through <see cref="Services.ApiAccess.EffectiveApiLimits"/>.
    /// </summary>
    public int? CertificatesPerHour { get; set; }

    /// <summary>The same for any 24 hours.</summary>
    public int? CertificatesPerDay { get; set; }
}

/// <summary>One public key an API client may sign with. A client can hold several, so a key can be replaced without a gap.</summary>
public class ApiClientKey
{
    public int Id { get; set; }

    public int ApiClientId { get; set; }
    public ApiClient ApiClient { get; set; } = null!;

    /// <summary>The key's JWK thumbprint (RFC 7638, SHA-256, base64url). One client cannot hold the same key twice.</summary>
    public string Thumbprint { get; set; } = string.Empty;

    /// <summary>The key identifier the app may put in its assertion's header: the one uploaded, or the thumbprint.</summary>
    public string KeyId { get; set; } = string.Empty;

    /// <summary>What kind of key it is, for people: "RSA 2048", "EC P-256".</summary>
    public string Kind { get; set; } = string.Empty;

    /// <summary>The public key as a JWK (RFC 7517). Public members only.</summary>
    public string KeyJson { get; set; } = string.Empty;

    public DateTime AddedAt { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// When the key stops being accepted (UTC). It comes from the upload: a certificate's end date or a JWK's
    /// <c>exp</c>. The portal never chooses it.
    /// </summary>
    public DateTime ExpiresAt { get; set; }

    /// <summary>
    /// What the owner uploaded for this key, as it was: the certificate as PEM, or the JWK. Public material only.
    /// Null for a key stored before uploads were kept.
    /// </summary>
    public string? Uploaded { get; set; }
}

/// <summary>
/// A client assertion the token endpoint has accepted, kept until the assertion expires so the same one is
/// refused if it is sent again.
/// </summary>
public class ApiClientAssertion
{
    public string ClientId { get; set; } = string.Empty;

    /// <summary>SHA-256 of the assertion's <c>jti</c>, as hex.</summary>
    public string JtiHash { get; set; } = string.Empty;

    /// <summary>When the assertion expires (UTC); the row can go after that.</summary>
    public DateTime ExpiresAt { get; set; }
}

/// <summary>A DPoP proof that was accepted, kept until it is too old to be accepted again (V10__api_dpop.sql).</summary>
public class ApiDpopProof
{
    /// <summary>SHA-256 of the proof key's thumbprint, a colon and the proof's <c>jti</c>, as hex.</summary>
    public string ProofHash { get; set; } = string.Empty;

    /// <summary>When the proof is too old to be accepted (UTC); the row can go after that.</summary>
    public DateTime ExpiresAt { get; set; }
}
