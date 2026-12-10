#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Common.Data.Entities;

/// <summary>
/// What a trust domain does when a post-quantum certificate would be issued under a classical (RSA or ECDSA) CA.
/// A quantum attacker who can forge the classical CA's signature can forge the post-quantum certificate too, so
/// such a chain gives no quantum protection.
/// </summary>
public enum PqcChainPolicy : byte
{
    /// <summary>No check. The default, so existing trust domains behave as before.</summary>
    Off = 0,

    /// <summary>Issue the certificate, but warn the operator and record the warning in the audit trail.</summary>
    Warn = 1,

    /// <summary>Refuse to issue, naming the classical CA.</summary>
    Require = 2,
}
