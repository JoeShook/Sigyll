#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Runtime.InteropServices;
using System.Security.Cryptography;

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
        return new HostPlatform(
            RuntimeInformation.OSDescription.Trim(),
            RuntimeInformation.FrameworkDescription,
            CryptoLibraryName(),
            available,
            PqcFamilies.Except(available).ToArray());
    }

    private static bool FamilySupported(string family) =>
        PqcAlgorithms.ForFamily(family) is { Count: > 0 } sets && PqcAlgorithms.IsSupported(sets[0].Id);

    private static string CryptoLibraryName()
    {
        if (System.OperatingSystem.IsWindows()) return "Windows CNG";
        if (System.OperatingSystem.IsMacOS()) return "Apple CryptoKit / Security framework";
        try
        {
            return $"OpenSSL {FormatOpenSslVersion(SafeEvpPKeyHandle.OpenSslVersion)}";
        }
        catch (Exception e) when (e is PlatformNotSupportedException or DllNotFoundException or EntryPointNotFoundException)
        {
            return "OpenSSL (version unknown)";
        }
    }

    /// <summary>
    /// OpenSSL packs its version into one number. Since 3.0 that is 0xMNN00PP0: major, minor, patch.
    /// 0x30500050 is 3.5.5.
    /// </summary>
    public static string FormatOpenSslVersion(long version) =>
        $"{(version >> 28) & 0xF}.{(version >> 20) & 0xFF}.{(version >> 4) & 0xFF}";
}
