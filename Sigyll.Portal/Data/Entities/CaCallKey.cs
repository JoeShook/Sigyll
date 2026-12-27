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
/// A signing key the portal made to prove itself to the CA on every call (V17__ca_call_keys.sql). The private
/// half is stored encrypted (<see cref="Services.CaCall.CaCallKeyProtector"/>) and leaves the portal only as
/// signatures; the public half is registered at the CA.
/// </summary>
public class CaCallKey
{
    public int Id { get; set; }

    /// <summary>The <c>kid</c>: the key's RFC 7638 thumbprint.</summary>
    public string KeyId { get; set; } = string.Empty;

    /// <summary>The public half as a JSON Web Key, with the expiry as <c>exp</c>.</summary>
    public string PublicJwk { get; set; } = string.Empty;

    /// <summary>The public half as a certificate the key signed itself, ending when the key expires.</summary>
    public string PublicPem { get; set; } = string.Empty;

    /// <summary>
    /// The private half, encrypted, as text: a PKCS #8 PEM for an ES256 key, the base64 of the seed for an ML-DSA key.
    /// </summary>
    public string ProtectedPrivateKey { get; set; } = string.Empty;

    /// <summary>The algorithm the key signs with, by its JOSE name. Keys made before this was kept are ES256.</summary>
    public string Algorithm { get; set; } = "ES256";

    /// <summary>The one key the portal signs with. A key not in use is waiting to be registered at the CA.</summary>
    public bool InUse { get; set; }

    public string CreatedBy { get; set; } = string.Empty;

    public DateTime CreatedAt { get; set; }

    /// <summary>When the key expires (UTC).</summary>
    public DateTime ExpiresAt { get; set; }
}
