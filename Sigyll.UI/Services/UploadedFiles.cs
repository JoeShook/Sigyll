#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.UI.Services;

/// <summary>
/// Files a browser sent, kept in the server's temporary folder while a page reads them. They can hold private keys,
/// so none stays there once the page is done with it, however that ended.
/// </summary>
public static class UploadedFiles
{
    /// <summary>
    /// Runs <paramref name="work"/> and then deletes <paramref name="files"/>, also when it failed. The files are
    /// read off the list afterwards, so work may add to it. A file that can't be deleted does not hide the outcome.
    /// </summary>
    public static async Task UseAsync(IEnumerable<FileInfo?> files, Func<Task> work)
    {
        try
        {
            await work();
        }
        finally
        {
            foreach (var file in files)
            {
                try { file?.Delete(); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
            }
        }
    }
}
