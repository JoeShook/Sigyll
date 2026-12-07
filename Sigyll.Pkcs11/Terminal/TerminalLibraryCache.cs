#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Net.Pkcs11Interop.HighLevelAPI;
using Net.Pkcs11Interop.Common;

namespace Sigyll.Pkcs11.Terminal;

/// <summary>
/// One initialised copy of each library the terminal has loaded, shared by every operator's terminal. A library is
/// initialised once per process, so the terminal never finalises one: that would close every session in the
/// process, including the signing provider's when it uses the same library. A library someone else finalised is
/// forgotten here and initialised again on the next <c>use</c>.
/// </summary>
internal static class TerminalLibraryCache
{
    private static readonly Dictionary<string, IPkcs11Library> Loaded = new(StringComparer.Ordinal);
    private static readonly Lock Gate = new();

    public static IPkcs11Library Get(string libraryPath)
    {
        var path = Path.GetFullPath(libraryPath);
        lock (Gate)
        {
            if (Loaded.TryGetValue(path, out var library))
            {
                try
                {
                    library.GetInfo();
                    return library;
                }
                catch (Pkcs11Exception ex) when (IsNotInitialized(ex.RV))
                {
                    // The signing provider finalised it while reconnecting (or its owner disposed it): load it again.
                    Loaded.Remove(path);
                }
            }

            NativeLibraryNames.Register();
            OpenScConfiguration.UseProfilesBesideLibrary(path);
            var factories = new Pkcs11InteropFactories();
            // Pkcs11Interop accepts CKR_CRYPTOKI_ALREADY_INITIALIZED, so this works when the signing provider
            // already has the same library open.
            library = factories.Pkcs11LibraryFactory.LoadPkcs11Library(factories, path, AppType.MultiThreaded);
            LoadedLibraries.KeepLoaded(path);
            Loaded[path] = library;
            return library;
        }
    }

    /// <summary>Drops the copy without finalising it, after the library reported it is no longer initialised.</summary>
    public static void Forget(string libraryPath)
    {
        lock (Gate)
            Loaded.Remove(Path.GetFullPath(libraryPath));
    }

    internal static bool IsNotInitialized(CKR reason) => reason == CKR.CKR_CRYPTOKI_NOT_INITIALIZED;
}
