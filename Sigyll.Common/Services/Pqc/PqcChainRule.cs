#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Common.Data.Entities;

namespace Sigyll.Common.Services.Pqc;

/// <summary>A CA in a certificate's issuing chain: its name and the algorithm of its key.</summary>
public sealed record PqcChainMember(string Name, string? KeyAlgorithm, int KeySize = 0);

/// <summary>
/// The post-quantum chain rule: a post-quantum certificate (ML-DSA, SLH-DSA, composite ML-DSA or ML-KEM subject key)
/// gets no quantum protection when any CA above it, up to the root, signs with RSA or ECDSA, because forging that
/// CA's signature forges the certificate. A classical certificate under a post-quantum CA is fine and is not flagged.
/// Trust domains choose what happens with <see cref="PqcChainPolicy"/>.
/// </summary>
public static class PqcChainRule
{
    public const string HardwareConflict =
        "A trust domain can't both require CA keys in an HSM and require post-quantum chains: no HSM provider Sigyll "
        + "supports makes post-quantum keys yet, so no post-quantum CA could be created here. Use Warn, or turn off the HSM rule.";

    /// <summary>
    /// The first classical CA in <paramref name="issuers"/> (nearest first, up to the root) above a post-quantum
    /// subject, or null when the subject is classical or the whole chain is post-quantum.
    /// </summary>
    public static PqcChainMember? FindClassicalIssuer(string? subjectAlgorithm, IEnumerable<PqcChainMember> issuers, int subjectKeySize = 0)
    {
        if (!PqcAlgorithms.IsPqc(subjectAlgorithm))
            return null;
        return issuers.FirstOrDefault(ca => !PqcAlgorithms.IsQuantumResistantSigner(ca.KeyAlgorithm, ca.KeySize));
    }

    /// <summary>Explains a mixed chain, naming the classical CA.</summary>
    public static string Describe(string? subjectAlgorithm, PqcChainMember classicalCa) =>
        $"A post-quantum certificate ({subjectAlgorithm}) would sit under the classical CA '{classicalCa.Name}' "
        + $"({DescribeKey(classicalCa)}). Anyone who can forge that CA's signature with a quantum computer could forge "
        + "this certificate too, so the chain gives no quantum protection.";

    /// <summary>Explains an existing certificate in a mixed chain, naming the classical CA.</summary>
    public static string DescribeExisting(string? subjectAlgorithm, PqcChainMember classicalCa) =>
        $"Mixed chain: a post-quantum key ({subjectAlgorithm}) under the classical CA '{classicalCa.Name}' "
        + $"({DescribeKey(classicalCa)}), so the chain gives no quantum protection.";

    /// <summary>The message when a <see cref="PqcChainPolicy.Require"/> trust domain refuses a mixed chain.</summary>
    public static string Refusal(string? subjectAlgorithm, PqcChainMember classicalCa) =>
        Describe(subjectAlgorithm, classicalCa)
        + " This trust domain requires post-quantum chains: issue it from a post-quantum CA (ML-DSA, SLH-DSA or composite ML-DSA all the way to the root).";

    /// <summary>The stricter of two policies, for a request whose trust domain differs from its issuing CA's.</summary>
    public static PqcChainPolicy Strictest(PqcChainPolicy a, PqcChainPolicy b) => a >= b ? a : b;

    private static string DescribeKey(PqcChainMember ca) => ca.KeyAlgorithm switch
    {
        null or "" => "unknown algorithm",
        "RSA" or "ECDSA" when ca.KeySize > 0 => $"{ca.KeyAlgorithm} {ca.KeySize}-bit",
        _ => ca.KeyAlgorithm,
    };
}
