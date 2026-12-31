#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;

namespace Sigyll.Signing.Tests;

/// <summary>Folder import reads from the one folder the deployment names, and every look into it is recorded.</summary>
public sealed class ImportFolderTests : IDisposable
{
    private const string Password = "import-folder-password";

    private readonly IDbContextFactory<SigyllDbContext> _dbFactory = new TestDbContextFactory();
    private readonly string _top = Directory.CreateTempSubdirectory("sigyll-import-folder-").FullName;
    private readonly string _import;
    private readonly string _outside;

    public ImportFolderTests()
    {
        _import = Directory.CreateDirectory(Path.Combine(_top, "import")).FullName;
        // Beside the import folder, and its name starts the same.
        _outside = Directory.CreateDirectory(Path.Combine(_top, "import-elsewhere")).FullName;
        MakeRoot(Path.Combine(_import, "Lab One"), "Lab One Root");
        MakeRoot(Path.Combine(_import, "batch", "Lab Two"), "Lab Two Root");
        MakeRoot(Path.Combine(_outside, "Private"), "Private Root");
    }

    [Fact]
    public async Task WithNoImportFolderSet_NothingIsRead_AndTheTryIsRecorded()
    {
        foreach (var unset in new[] { null, "", "  " })
        {
            var service = Service(new ImportFolder(unset));

            (await Should.ThrowAsync<ImportFolderException>(() => service.ScanCertStoreAsync(_import, Password))).Message.ShouldContain("Import:Folder");
            (await service.ImportTrustDomainAsync(Path.Combine(_import, "Lab One"), Password)).errors.ShouldHaveSingleItem().ShouldContain("Import:Folder");
        }

        await using var db = _dbFactory.CreateDbContext();
        (await db.TrustDomains.AnyAsync()).ShouldBeFalse();
        (await db.AuditEvents.CountAsync(e => !e.Succeeded && e.Action == AuditActions.ImportFolderScanned)).ShouldBe(3);
        (await db.AuditEvents.CountAsync(e => !e.Succeeded && e.Action == AuditActions.TreeImported)).ShouldBe(3);
    }

    public static TheoryData<string> WaysOut => new("..", "../import-elsewhere", "Lab One/../../import-elsewhere", "{outside}", "{outside}/Private", "{top}", "//files.example.test/share", "{outside}/not-there");

    [Theory]
    [MemberData(nameof(WaysOut))]
    public async Task APathOutsideTheImportFolder_IsRefused_InTheSameWordsWhetherOrNotItIsThere(string path)
    {
        path = path.Replace("{outside}", _outside).Replace("{top}", _top);
        var service = Service();

        var refusal = (await Should.ThrowAsync<ImportFolderException>(() => service.ScanCertStoreAsync(path, Password))).Message;
        var (imported, errors) = await service.ImportTrustDomainAsync(path, Password);

        refusal.ShouldBe($"That is not in the import folder. Folder import reads only from {_import}.");
        imported.ShouldBe(0);
        errors.ShouldBe([refusal]);
        await using var db = _dbFactory.CreateDbContext();
        (await db.TrustDomains.AnyAsync()).ShouldBeFalse();
        var recorded = await db.AuditEvents.SingleAsync(e => e.Action == AuditActions.ImportFolderScanned);
        recorded.Succeeded.ShouldBeFalse();
        recorded.Actor.ShouldNotBeNullOrEmpty();
        recorded.Detail!.ShouldContain(path);
        recorded.Detail!.ShouldContain("0 items found, 0 imported");
    }

    [Fact]
    public async Task ALinkThatLeadsOut_IsNotFollowed()
    {
        Link(Path.Combine(_import, "way-out"), _outside);
        var service = Service();

        // As the folder to scan, by a path through it, and as a trust domain's folder.
        await Should.ThrowAsync<ImportFolderException>(() => service.ScanCertStoreAsync("way-out", Password));
        await Should.ThrowAsync<ImportFolderException>(() => service.ScanCertStoreAsync("way-out/Private", Password));
        (await service.ImportTrustDomainAsync(Path.Combine(_import, "way-out", "Private"), Password)).imported.ShouldBe(0);
        var linked = (await service.ScanCertStoreAsync("", Password)).Single(p => p.TrustDomainName == "way-out");
        linked.IsValid.ShouldBeFalse();
        linked.Errors.ShouldHaveSingleItem().ShouldContain("outside the import folder");
        linked.RootCaCount.ShouldBe(0);

        // And as one of the folders inside a trust domain's.
        Link(Path.Combine(_import, "Lab One", "issued"), Path.Combine(_outside, "Private"));
        var preview = (await service.ScanCertStoreAsync("", Password)).Single(p => p.TrustDomainName == "Lab One");
        preview.IssuedCertCount.ShouldBe(0);
        preview.Errors.ShouldHaveSingleItem().ShouldContain("issued");
        var (imported, errors) = await service.ImportTrustDomainAsync(Path.Combine(_import, "Lab One"), Password);
        imported.ShouldBe(1);
        errors.ShouldHaveSingleItem().ShouldContain("issued");
        await using var db = _dbFactory.CreateDbContext();
        (await db.IssuedCertificates.AnyAsync()).ShouldBeFalse();
    }

    [Fact]
    public async Task ALinkedFile_IsNotFollowedOut()
    {
        try
        {
            File.CreateSymbolicLink(Path.Combine(_import, "Lab One", "stolen.p12"), Path.Combine(_outside, "Private", "root.p12"));
        }
        catch (Exception ex) when (OperatingSystem.IsWindows() && ex is IOException or UnauthorizedAccessException)
        {
            return; // Windows lets only some accounts link a file; the folder links above need no such right.
        }

        var preview = (await Service().ScanCertStoreAsync("", Password)).Single(p => p.TrustDomainName == "Lab One");

        preview.RootCaCount.ShouldBe(1);
        preview.Errors.ShouldHaveSingleItem().ShouldContain("stolen.p12");
        await Should.ThrowAsync<ImportFolderException>(() =>
            Service().FileOpensAsync(Path.Combine(_import, "Lab One", "stolen.p12"), Password));
    }

    [Fact]
    public async Task ALinkThatStaysInside_AndAnImportFolderThatIsItselfALink_Work()
    {
        Link(Path.Combine(_import, "again"), Path.Combine(_import, "batch"));
        Link(Path.Combine(_top, "by-another-name"), _import);

        (await Service().ScanCertStoreAsync("again", Password)).ShouldHaveSingleItem().IsValid.ShouldBeTrue();
        (await Service(new ImportFolder(Path.Combine(_top, "by-another-name"))).ScanCertStoreAsync("batch", Password))
            .ShouldHaveSingleItem().TrustDomainName.ShouldBe("Lab Two");
    }

    [Fact]
    public async Task EveryScan_IsRecorded_ThoughItImportsNothing_AndSoIsAnImportThatIsTurnedAway()
    {
        var service = Service();

        (await service.ScanCertStoreAsync("batch", Password)).ShouldHaveSingleItem().IsValid.ShouldBeTrue();
        (await service.ScanCertStoreAsync(Path.Combine(_import, "batch"), Password)).Count.ShouldBe(1);
        (await Should.ThrowAsync<ImportFolderException>(() => service.ScanCertStoreAsync("nothing-here", Password)))
            .Message.ShouldBe("There is no folder \"nothing-here\" in the import folder.");
        (await service.ImportTrustDomainAsync(Path.Combine(_import, "Lab One"), Password)).imported.ShouldBe(1);
        (await service.ImportTrustDomainAsync(Path.Combine(_import, "Lab One"), Password)).imported.ShouldBe(0);

        await using var db = _dbFactory.CreateDbContext();
        var events = await db.AuditEvents.OrderBy(e => e.Id).ToListAsync();
        var batch = Path.Combine(_import, "batch");
        events.Select(e => (e.Action, e.Succeeded)).ShouldBe(
        [
            (AuditActions.ImportFolderScanned, true), (AuditActions.ImportFolderScanned, true), (AuditActions.ImportFolderScanned, false),
            (AuditActions.TreeImported, true), (AuditActions.TreeImported, false),
        ]);
        events[0].Detail.ShouldBe($"Scanned {batch}: 1 items found, 0 imported. Folders: Lab Two.");
        events[1].Detail.ShouldBe(events[0].Detail);
        events[3].Detail!.ShouldContain("1 items found, 1 imported");
        events[4].Detail!.ShouldContain("1 items found, 0 imported");
        events[4].Detail!.ShouldContain("already exists");
        events.ShouldAllBe(e => e.Actor == "test");
    }

    [Fact]
    public async Task AFolderSettingThatCannotBeUsed_SaysWhy()
    {
        foreach (var (folder, why) in new[]
                 {
                     (Path.Combine(_top, "missing"), "does not exist"),
                     ("certs", "full path"),
                     (Path.GetPathRoot(_top)!, "whole drive"),
                 })
        {
            var refusal = await Should.ThrowAsync<ImportFolderException>(() => Service(new ImportFolder(folder)).ScanCertStoreAsync("", Password));
            refusal.Message.ShouldContain(why);
            refusal.Message.ShouldContain("Import:Folder");
        }
    }

    [Fact]
    public async Task ItTakesAnAdmin()
    {
        var service = new CertificateImportService(_dbFactory, TestOperators.With(Permission.View, Permission.Operate),
            NullLogger<CertificateImportService>.Instance, importFolder: new ImportFolder(_import));

        await Should.ThrowAsync<OperatorAccessDeniedException>(() => service.ScanCertStoreAsync("", Password));
        await Should.ThrowAsync<OperatorAccessDeniedException>(() => service.ImportTrustDomainAsync(Path.Combine(_import, "Lab One"), Password));
        await Should.ThrowAsync<OperatorAccessDeniedException>(() => service.FileOpensAsync(Path.Combine(_import, "Lab One", "root.p12"), Password));

        await using var db = _dbFactory.CreateDbContext();
        (await db.TrustDomains.AnyAsync()).ShouldBeFalse();
    }

    private CertificateImportService Service(ImportFolder? folder = null) =>
        new(_dbFactory, TestOperators.Full, NullLogger<CertificateImportService>.Instance, importFolder: folder ?? new ImportFolder(_import));

    private static void MakeRoot(string folder, string name)
    {
        Directory.CreateDirectory(folder);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        using var root = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        File.WriteAllBytes(Path.Combine(folder, "root.p12"), root.Export(X509ContentType.Pkcs12, Password));
    }

    /// <summary>A folder link: a symbolic link, or on Windows a junction, which any account may make.</summary>
    private static void Link(string at, string to)
    {
        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateSymbolicLink(at, to);
            return;
        }
        using var made = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{at}\" \"{to}\"") { CreateNoWindow = true, RedirectStandardOutput = true })!;
        made.WaitForExit();
        made.ExitCode.ShouldBe(0);
    }

    public void Dispose()
    {
        // The links first, so that nothing is deleted through one.
        // A link reached through another is gone already.
        foreach (var link in new DirectoryInfo(_top).EnumerateDirectories("*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0 })
                     .Where(d => d.LinkTarget != null).ToList())
            if (Directory.Exists(link.FullName))
                link.Delete();
        Directory.Delete(_top, recursive: true);
    }
}
