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

namespace Sigyll.Contracts;

/// <summary>
/// What a Sigyll app is running on: the operating system, the .NET runtime, and the library .NET does its
/// cryptography with. The same for the CA and the portal, each of which shows it in its system status.
/// </summary>
public sealed record HostRuntime(string OperatingSystem, string Runtime, string CryptoLibrary)
{
    public static HostRuntime Current { get; } = new(
        RuntimeInformation.OSDescription.Trim(), RuntimeInformation.FrameworkDescription, CryptoLibraryName());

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
