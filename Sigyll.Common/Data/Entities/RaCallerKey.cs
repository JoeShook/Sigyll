#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Common.Data.Entities;

/// <summary>
/// The public half of a key the portal signs its calls to the RA API with (V22__ra_caller_keys.sql). An Admin
/// registers it; the CA then takes a call signed with it until the key expires or is revoked. Several can be
/// registered at once, so a new key can be added before the old one is retired.
/// </summary>
public class RaCallerKey
{
    public int Id { get; set; }

    /// <summary>What the Admin called it, such as the portal it belongs to.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>The key's RFC 7638 thumbprint, which a call names it by (<c>kid</c>).</summary>
    public string KeyId { get; set; } = string.Empty;

    /// <summary>The key alone, as a PEM public key.</summary>
    public string PublicKeyPem { get; set; } = string.Empty;

    /// <summary>
    /// The one signature algorithm the key is taken with, by its JOSE name (<c>ES256</c>, <c>ML-DSA-65</c>, …),
    /// read from the key when it was registered. Keys registered before this was kept are ES256.
    /// </summary>
    public string Algorithm { get; set; } = "ES256";

    public string CreatedBy { get; set; } = string.Empty;

    public DateTime CreatedAt { get; set; }

    /// <summary>When the key expires (UTC), from the certificate or JSON Web Key it was registered with.</summary>
    public DateTime ExpiresAt { get; set; }

    /// <summary>When an Admin revoked it (UTC); null while it stands.</summary>
    public DateTime? RevokedAt { get; set; }

    public string? RevokedBy { get; set; }

    /// <summary>About when a call signed with it was last taken (UTC); kept to within a few minutes.</summary>
    public DateTime? LastUsedAt { get; set; }
}
