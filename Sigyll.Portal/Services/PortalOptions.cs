#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Portal.Services;

/// <summary>
/// Portal configuration (config section "Portal"): how to reach the CA core's internal RA API and
/// the passkey relying-party domain.
/// </summary>
public class PortalOptions
{
    /// <summary>Base URL of the CA core (e.g. https://localhost:7200).</summary>
    public string CaBaseUrl { get; set; } = string.Empty;

    /// <summary>When true, authenticate to the CA with a client certificate (mTLS). When false,
    /// use the dev API-key header. Always true in production.</summary>
    public bool UseMtls { get; set; }

    /// <summary>Dev fallback shared secret sent as <c>X-RA-ApiKey</c> to the CA.</summary>
    public string? RaApiKey { get; set; }

    /// <summary>How the portal signs its calls to the CA (<c>Portal:CaCall</c>).</summary>
    public CaCallOptions CaCall { get; set; } = new();

    public PasskeyOptions Passkey { get; set; } = new();

    public class CaCallOptions
    {
        /// <summary>Who the portal says it is in a call token (<c>iss</c>). Unset: <c>sigyll-portal</c>.</summary>
        public string? Issuer { get; set; }

        /// <summary>Who a call token is made out to (<c>aud</c>): the CA's <c>Ra:Audience</c>. Unset: <c>sigyll-ca</c>.</summary>
        public string? Audience { get; set; }

        /// <summary>
        /// The portal's signing key (EC P-256, or ML-DSA with its seed; PKCS #8, PEM with or without its BEGIN and END lines), for a
        /// deployment or the AppHost that hands the key over itself. Set, the keys on the CA connection page are
        /// not used and nothing there can be changed. Its public half goes in the CA's <c>Ra:CallerKeys</c>.
        /// </summary>
        public string? PrivateKey { get; set; }

        /// <summary>True sends no shared key, whatever <see cref="PortalOptions.RaApiKey"/> holds.</summary>
        public bool SignedOnly { get; set; }
    }

    public class PasskeyOptions
    {
        /// <summary>Relying Party ID for passkeys (e.g. "localhost"). Pinned explicitly for a CA.</summary>
        public string? ServerDomain { get; set; }
    }
}
