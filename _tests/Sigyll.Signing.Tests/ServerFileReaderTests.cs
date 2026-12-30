#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using Sigyll.Common.Security;
using Sigyll.Common.Services;

namespace Sigyll.Signing.Tests;

public sealed class ServerFileReaderTests : IDisposable
{
    private readonly DirectoryInfo _folder = Directory.CreateTempSubdirectory("sigyll-server-file-");
    private string FileNamed(string name) => Path.Combine(_folder.FullName, name);

    public void Dispose() => _folder.Delete(recursive: true);

    [Fact]
    public async Task AnOperator_ReadsAFileByItsPath()
    {
        File.WriteAllBytes(FileNamed("client.p12"), [1, 2, 3]);

        var (bytes, name) = await new ServerFileReader(TestOperators.With(Permission.Operate)).ReadAsync($" \"{FileNamed("client.p12")}\" ");

        bytes.ShouldBe(new byte[] { 1, 2, 3 });
        name.ShouldBe("client.p12");
        (await Should.ThrowAsync<FileNotFoundException>(() =>
            new ServerFileReader(TestOperators.Full).ReadAsync(FileNamed("other.p12")))).Message.ShouldStartWith("File not found on the server");
    }

    [Fact]
    public async Task SomeoneWhoMayOnlyLook_LearnsNothing_NotEvenWhetherTheFileIsThere()
    {
        File.WriteAllBytes(FileNamed("client.p12"), [1, 2, 3]);
        var reader = new ServerFileReader(TestOperators.With(Permission.View));

        var there = await Should.ThrowAsync<OperatorAccessDeniedException>(() => reader.ReadAsync(FileNamed("client.p12")));
        var missing = await Should.ThrowAsync<OperatorAccessDeniedException>(() => reader.ReadAsync(FileNamed("other.p12")));

        missing.Message.ShouldBe(there.Message);
    }

    [Fact]
    public async Task AFileLargerThanAnUploadMayBe_IsRefused()
    {
        await using (var large = File.Create(FileNamed("large.bin")))
            large.SetLength(ServerFileReader.MaxBytes + 1);

        (await Should.ThrowAsync<InvalidDataException>(() => new ServerFileReader(TestOperators.Full).ReadAsync(FileNamed("large.bin"))))
            .Message.ShouldStartWith("The file is larger than 10 MB");
    }
}
