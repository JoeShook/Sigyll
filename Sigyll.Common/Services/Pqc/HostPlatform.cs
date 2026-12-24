#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Contracts;

namespace Sigyll.Common.Services.Pqc;

/// <summary>
/// What this Sigyll is running on, as far as its cryptography goes: the operating system, the .NET runtime, the
/// library .NET does its cryptography with, and which post-quantum algorithms that library offers. Shown in the
/// System status panel, so "not available here" has an answer.
/// </summary>
public sealed record HostPlatform(
    string OperatingSystem,
    string Runtime,
    string CryptoLibrary,
    IReadOnlyList<string> PqcAvailable,
    IReadOnlyList<string> PqcMissing)
{
    private static readonly string[] PqcFamilies = ["ML-DSA", "SLH-DSA", "ML-KEM", "Composite ML-DSA"];

    public static HostPlatform Current { get; } = Read();

    /// <summary>One line for the post-quantum row: what works, and what the host lacks.</summary>
    public string PqcSummary =>
        PqcMissing.Count == 0 ? "All available"
        : PqcAvailable.Count == 0 ? "Not available"
        : $"{string.Join(", ", PqcAvailable)} only";

    private static HostPlatform Read()
    {
        var available = PqcFamilies.Where(FamilySupported).ToArray();
        var runtime = HostRuntime.Current;
        return new HostPlatform(
            runtime.OperatingSystem,
            runtime.Runtime,
            runtime.CryptoLibrary,
            available,
            PqcFamilies.Except(available).ToArray());
    }

    private static bool FamilySupported(string family) =>
        PqcAlgorithms.ForFamily(family) is { Count: > 0 } sets && PqcAlgorithms.IsSupported(sets[0].Id);

    /// <summary>OpenSSL's version number as major.minor.patch (<see cref="HostRuntime.FormatOpenSslVersion"/>).</summary>
    public static string FormatOpenSslVersion(long version) => HostRuntime.FormatOpenSslVersion(version);
}
