#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using Sigyll.UI.Services;

namespace Sigyll.Signing.Tests;

public class UploadedFilesTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnUploadedFile_IsGoneOnceThePageIsDoneWithIt(bool fails)
    {
        var sent = new FileInfo(Path.GetTempFileName());
        var files = new List<FileInfo?> { sent, null };
        FileInfo? added = null;

        async Task WorkAsync()
        {
            (await File.ReadAllBytesAsync(sent.FullName)).ShouldBeEmpty();
            files.Add(added = new FileInfo(Path.GetTempFileName()));
            if (fails) throw new InvalidDataException("not a certificate");
        }

        if (fails)
            await Should.ThrowAsync<InvalidDataException>(() => UploadedFiles.UseAsync(files, WorkAsync));
        else
            await UploadedFiles.UseAsync(files, WorkAsync);

        File.Exists(sent.FullName).ShouldBeFalse();
        File.Exists(added!.FullName).ShouldBeFalse();
    }
}
