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
/// The sign-in provider as a portal admin set it up on the Sign-in provider page (V11__sign_in_provider.sql).
/// One row at most, with <see cref="Id"/> 1.
/// </summary>
public class SignInProviderSettings
{
    public const int TheOnlyId = 1;

    public int Id { get; set; } = TheOnlyId;

    /// <summary>Whether people sign in through the provider. Off keeps the settings for later.</summary>
    public bool Enabled { get; set; }

    /// <summary>The provider's issuer, exactly as it names itself.</summary>
    public string Issuer { get; set; } = string.Empty;

    public string ClientId { get; set; } = string.Empty;

    /// <summary>The name on the sign-in button.</summary>
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>True: a public client, PKCE alone. False: the portal signs with its key in use.</summary>
    public bool PublicClient { get; set; }

    /// <summary><c>amr</c> values that mean a second factor was used, separated by spaces.</summary>
    public string SecondFactorAmr { get; set; } = string.Empty;

    /// <summary><c>acr</c> values that mean a second factor was used, separated by spaces.</summary>
    public string SecondFactorAcr { get; set; } = string.Empty;

    public bool AllowNewAccounts { get; set; } = true;

    /// <summary>Whether the portal's own sign-in stays open beside the provider, for portal admins only.</summary>
    public bool EmergencyAdminSignIn { get; set; } = true;

    public string UpdatedBy { get; set; } = string.Empty;

    /// <summary>When the settings were last saved (UTC). Other instances notice a change by it.</summary>
    public DateTime UpdatedAt { get; set; }
}

/// <summary>
/// A signing key the portal made to prove itself to the sign-in provider. The private half is stored encrypted
/// (<see cref="Services.SignIn.ISignInKeyProtector"/>) and leaves the portal only as signatures.
/// </summary>
public class SignInProviderKey
{
    public int Id { get; set; }

    /// <summary>The <c>kid</c>: the key's RFC 7638 thumbprint.</summary>
    public string KeyId { get; set; } = string.Empty;

    public string Algorithm { get; set; } = string.Empty;

    public string PublicJwk { get; set; } = string.Empty;

    public string PublicPem { get; set; } = string.Empty;

    public string ProtectedPrivateKey { get; set; } = string.Empty;

    /// <summary>The one key the portal signs with. A key not in use is waiting to be registered at the provider.</summary>
    public bool InUse { get; set; }

    public string CreatedBy { get; set; } = string.Empty;

    public DateTime CreatedAt { get; set; }

    /// <summary>
    /// When the key expires (UTC): the end date of its certificate and the <c>exp</c> of its JWK. Null for a key
    /// made before keys had an expiry.
    /// </summary>
    public DateTime? ExpiresAt { get; set; }
}
