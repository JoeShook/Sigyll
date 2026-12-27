#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using Sigyll.Common.Services.Publishing;

namespace Sigyll.Signing.Tests;

public class PublishingPathPolicyTests
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "sigyll-publish-root");

    [Fact]
    public void APlainName_ResolvesInsideTheFolder()
    {
        var policy = new PublishingPathPolicy([_root], requireAllowedRoot: true);

        var path = policy.Resolve(Path.Combine(_root, "lab"), "crls", "Lab Issuing CA (2026).crl");

        path.ShouldBe(Path.Combine(_root, "lab", "crls", "Lab Issuing CA (2026).crl"));
    }

    [Theory]
    [InlineData("../escape.crl")]
    [InlineData("..")]
    [InlineData("a/b.crl")]
    [InlineData("a\\b.crl")]
    [InlineData("C:evil.crl")]
    [InlineData("")]
    [InlineData("   ")]
    public void NamesWithPathCharacters_AreRefused(string fileName)
    {
        Should.Throw<PublishingPathException>(
            () => PublishingPathPolicy.Unrestricted.Resolve(_root, "crls", fileName));
    }

    [Theory]
    [InlineData(@"C:\Source\certs\wwwroot", "")]
    [InlineData(@"c:/source/certs/wwwroot/", "")]
    [InlineData(@"C:\Source\certs\wwwroot\lab", "lab")]
    public void AFolderThatIsAMountHere_ResolvesUnderTheMount(string asTheTrustDomainSaysIt, string under)
    {
        var mount = Path.Combine(_root, "mount");
        var policy = new PublishingPathPolicy([], requireAllowedRoot: false,
            [new PublishingFolderMapping(@"C:\Source\certs\wwwroot", mount)]);

        var path = policy.Resolve(asTheTrustDomainSaysIt, "crls", "Lab CA.crl");

        path.ShouldBe(Path.GetFullPath(Path.Combine(mount, under, "crls", "Lab CA.crl")));
    }

    [Theory]
    // Five folders up from the project folder is C:\Source; seven is past the root, which stays C:\.
    [InlineData(@"..\..\..\..\..\UDAP\certs\wwwroot", "source-udap")]
    [InlineData(@"..\..\..\..\..\..\..\UDAP\certs\wwwroot", "udap")]
    [InlineData(@"C:\Source\GitHub\..\UDAP\certs\wwwroot\", "source-udap")]
    public void AFolderWrittenRelativeToTheHostsProjectFolder_FindsItsMount(string asTheTrustDomainSaysIt, string mountName)
    {
        var policy = new PublishingPathPolicy([], requireAllowedRoot: false,
            [
                new PublishingFolderMapping(@"C:\Source\UDAP\certs\wwwroot", Path.Combine(_root, "source-udap")),
                new PublishingFolderMapping(@"C:\UDAP\certs\wwwroot", Path.Combine(_root, "udap")),
            ],
            relativeFolderBase: @"C:\Source\GitHub\JoeShook\udap-tools\Sigyll\Sigyll");

        policy.Resolve(asTheTrustDomainSaysIt, "crls", "Lab CA.crl")
            .ShouldBe(Path.GetFullPath(Path.Combine(_root, mountName, "crls", "Lab CA.crl")));
    }

    [Fact]
    public void ARelativeFolderWithNoMount_IsLeftAsItIs()
    {
        var policy = new PublishingPathPolicy([], requireAllowedRoot: false,
            [new PublishingFolderMapping(@"C:\Source\UDAP", Path.Combine(_root, "mount"))],
            relativeFolderBase: @"C:\Source\GitHub\Sigyll\Sigyll");

        policy.MapFolder("published").ShouldBe("published");
    }

    [Fact]
    public void AMappedFolder_IsStillHeldToTheAllowedRoots()
    {
        var mount = Path.Combine(_root, "mount");
        var mapping = new PublishingFolderMapping(@"C:\Source\certs", mount);

        // The allowed root is written the host's way too, and is mapped the same.
        var policy = new PublishingPathPolicy([@"C:\Source\certs\wwwroot"], requireAllowedRoot: true, [mapping]);

        policy.Resolve(@"C:\Source\certs\wwwroot", "crls", "a.crl")
            .ShouldBe(Path.GetFullPath(Path.Combine(mount, "wwwroot", "crls", "a.crl")));
        Should.Throw<PublishingPathException>(() => policy.Resolve(@"C:\Source\certs\other", "crls", "a.crl"));
    }

    [Fact]
    public void AFolderThatOnlyStartsLikeAMappedOne_IsNotMapped()
    {
        var policy = new PublishingPathPolicy([], requireAllowedRoot: false,
            [new PublishingFolderMapping(@"C:\Source\certs", Path.Combine(_root, "mount"))]);

        policy.MapFolder(@"C:\Source\certs-old").ShouldBe(@"C:\Source\certs-old");
        policy.MapFolder("gs://ca-files/lab").ShouldBe("gs://ca-files/lab");
    }

    [Fact]
    public void AFolderOutsideTheAllowedRoots_IsRefused()
    {
        var policy = new PublishingPathPolicy([_root], requireAllowedRoot: true);

        Should.Throw<PublishingPathException>(() => policy.Resolve(Path.GetTempPath(), "crls", "ca.crl"));
        Should.Throw<PublishingPathException>(() => policy.Resolve(_root + "-sibling", "crls", "ca.crl"));
        Should.Throw<PublishingPathException>(() => policy.Resolve(Path.Combine(_root, ".."), "crls", "ca.crl"));
    }

    [Fact]
    public void WithoutRoots_RequiringThemRefusesEverything_AndUnrestrictedAllowsAnyFolder()
    {
        Should.Throw<PublishingPathException>(
            () => new PublishingPathPolicy([], requireAllowedRoot: true).Resolve(_root, "crls", "ca.crl"));

        PublishingPathPolicy.Unrestricted.Resolve(Path.GetTempPath(), "crls", "ca.crl")
            .ShouldBe(Path.Combine(Path.GetTempPath(), "crls", "ca.crl"));
    }

    [Fact]
    public void ABucketLocation_ResolvesToAnObjectUnderItsPrefix()
    {
        var policy = new PublishingPathPolicy(["gs://ca-files/lab"], requireAllowedRoot: true);

        policy.ResolveBucket("gs://ca-files/lab", "crls", "Lab Issuing CA.crl")
            .ShouldBe(new BucketLocation("ca-files", "lab/crls/Lab Issuing CA.crl"));
        policy.ResolveBucket("gs://ca-files/lab/2026/", "certs", "ca.cer")
            .ShouldBe(new BucketLocation("ca-files", "lab/2026/certs/ca.cer"));
        new PublishingPathPolicy(["gs://ca-files"], requireAllowedRoot: true)
            .ResolveBucket("gs://ca-files", "crls", "ca.crl")
            .ShouldBe(new BucketLocation("ca-files", "crls/ca.crl"));
    }

    [Theory]
    [InlineData("gs://other-bucket/lab")]      // another bucket
    [InlineData("gs://ca-files")]              // above the allowed prefix
    [InlineData("gs://ca-files/lab-sibling")]  // a prefix that only starts the same
    [InlineData("gs://ca-files/lab/../other")]
    [InlineData("gs://ca-files/lab//x")]
    [InlineData("gs://CA-Files/lab")]
    [InlineData("gs://")]
    public void ABucketLocationOutsideTheAllowedOnes_IsRefused(string basePath)
    {
        var policy = new PublishingPathPolicy(["gs://ca-files/lab"], requireAllowedRoot: true);

        Should.Throw<PublishingPathException>(() => policy.ResolveBucket(basePath, "crls", "ca.crl"));
    }

    [Fact]
    public void FolderRootsDoNotAllowBuckets_AndBucketRootsDoNotAllowFolders()
    {
        Should.Throw<PublishingPathException>(
            () => new PublishingPathPolicy([_root], requireAllowedRoot: true).ResolveBucket("gs://ca-files", "crls", "ca.crl"));
        Should.Throw<PublishingPathException>(
            () => new PublishingPathPolicy(["gs://ca-files"], requireAllowedRoot: true).Resolve(_root, "crls", "ca.crl"));
        Should.Throw<PublishingPathException>(
            () => PublishingPathPolicy.Unrestricted.ResolveBucket("gs://ca-files", "crls", "../ca.crl"));
    }

    [Fact]
    public async Task PublishedFiles_WritesABucketLocationToTheStore_AndAFolderToDisk()
    {
        var folder = Path.Combine(Path.GetTempPath(), "sigyll-published-" + Guid.NewGuid().ToString("N"));
        var store = new FakeBucketStore();
        var files = new PublishedFiles(new PublishingPathPolicy(["gs://ca-files", folder], requireAllowedRoot: true), store);
        try
        {
            (await files.ExistsAsync("gs://ca-files/lab", "crls", "ca.crl")).ShouldBeFalse();
            (await files.WriteAsync("gs://ca-files/lab", "crls", "ca.crl", [1, 2, 3])).ShouldBe("gs://ca-files/lab/crls/ca.crl");
            await files.WriteAsync("gs://ca-files/lab", "certs", "ca.cer", [4]);
            (await files.ExistsAsync("gs://ca-files/lab", "crls", "ca.crl")).ShouldBeTrue();

            var crl = store.Objects["gs://ca-files/lab/crls/ca.crl"];
            crl.Bytes.ShouldBe([1, 2, 3]);
            crl.ContentType.ShouldBe("application/pkix-crl");
            crl.CacheControl.ShouldBe("public, max-age=300");
            store.Objects["gs://ca-files/lab/certs/ca.cer"].ContentType.ShouldBe("application/pkix-cert");

            var path = await files.WriteAsync(folder, "crls", "ca.crl", [9]);
            File.ReadAllBytes(path).ShouldBe([9]);
            (await files.ExistsAsync(folder, "crls", "ca.crl")).ShouldBeTrue();
            store.Writes.ShouldBe(2);
        }
        finally
        {
            if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public async Task PublishedFiles_WithoutABucketStore_RefusesABucketLocation()
    {
        await Should.ThrowAsync<PublishingPathException>(
            () => PublishedFiles.Unrestricted.WriteAsync("gs://ca-files", "crls", "ca.crl", [1]));
    }

    [Fact]
    public void AddressesUnderTheBaseUrl_DecideTheFolderAndFile()
    {
        PublishedLocations.Under("http://ca.example.test",
                ["http://ca.example.test/crl/Lab%20CA.crl", "https://CA.example.test/crl/Lab%20CA.crl", "http://ca.example.test/top.crl"])
            .ShouldBe([new PublishLocation("crl", "Lab CA.crl"), new PublishLocation("", "top.crl")]);

        // A base URL with a path only owns what is under that path.
        PublishedLocations.Under("http://ca.example.test/pki/",
                ["http://ca.example.test/pki/a/b/x.crl", "http://ca.example.test/other/y.crl"])
            .ShouldBe([new PublishLocation("a/b", "x.crl")]);

        PublishedLocations.IsUnder("http://ca.example.test/pki/", "http://ca.example.test/pki/a/b/x.crl").ShouldBeTrue();
        PublishedLocations.IsUnder("http://ca.example.test/pki/", "http://ca.example.test/other/y.crl").ShouldBeFalse();
    }

    [Theory]
    [InlineData("http://other.example.test/crl/x.crl")]
    [InlineData("http://ca.example.test:8080/crl/x.crl")]
    [InlineData("ldap://ca.example.test/cn=x")]
    [InlineData("http://ca.example.test/crl/")]
    [InlineData("not an address")]
    public void AnAddressThatIsNotUnderTheBaseUrl_IsNotWritten(string address)
    {
        // Nothing is written at a guessed place: the file goes where an address says, or nowhere.
        PublishedLocations.Under("http://ca.example.test", [address]).ShouldBeEmpty();
        PublishedLocations.Under("http://ca.example.test", []).ShouldBeEmpty();
    }

    [Theory]
    [InlineData("..")]
    [InlineData("a/../b")]
    [InlineData("a//b")]
    [InlineData("a\\b")]
    [InlineData("/a")]
    public void AFolderThatLeavesThePublishingLocation_IsRefused(string folder)
    {
        Should.Throw<PublishingPathException>(() => PublishingPathPolicy.Unrestricted.Resolve(_root, folder, "ca.crl"));
        Should.Throw<PublishingPathException>(() => PublishingPathPolicy.Unrestricted.ResolveBucket("gs://ca-files", folder, "ca.crl"));
    }

    [Fact]
    public void NestedFolders_AndNoFolder_AreAllowed()
    {
        PublishingPathPolicy.Unrestricted.ResolveBucket("gs://ca-files/pki", "certs/intermediates", "ca.cer")
            .ShouldBe(new BucketLocation("ca-files", "pki/certs/intermediates/ca.cer"));
        PublishingPathPolicy.Unrestricted.ResolveBucket("gs://ca-files", "", "ca.cer")
            .ShouldBe(new BucketLocation("ca-files", "ca.cer"));
        PublishingPathPolicy.Unrestricted.Resolve(_root, "certs/intermediates", "ca.cer")
            .ShouldBe(Path.Combine(_root, "certs", "intermediates", "ca.cer"));
    }
}
