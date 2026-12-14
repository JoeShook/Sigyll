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
}
