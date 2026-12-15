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
using Sigyll.Common.Security;
using Sigyll.Common.Services.Publishing;

namespace Sigyll.Signing.Tests;

/// <summary>Trying out a publishing location before a trust domain is pointed at it.</summary>
public sealed class PublishingLocationServiceTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), $"sigyll-publish-check-{Guid.NewGuid():N}");
    private readonly FakeBucketStore _buckets = new();

    public void Dispose()
    {
        if (Directory.Exists(_folder)) Directory.Delete(_folder, recursive: true);
    }

    private PublishingLocationService Service(IOperatorContext? op = null, params string[] roots)
    {
        var policy = roots.Length == 0
            ? new PublishingPathPolicy(["gs://crl.example.test/staging"], requireAllowedRoot: true)
            : new PublishingPathPolicy(roots, requireAllowedRoot: true);
        return new PublishingLocationService(op ?? TestOperators.Full, policy, new PublishedFiles(policy, _buckets));
    }

    [Fact]
    public async Task A_bucket_location_that_works_is_written_read_and_left_clean()
    {
        var result = await Service().CheckAsync(" gs://crl.example.test/staging/lab ");

        result.Succeeded.ShouldBeTrue(result.Message);
        result.Location.ShouldBe("gs://crl.example.test/staging/lab");
        _buckets.Writes.ShouldBe(1);
        _buckets.Objects.ShouldBeEmpty();
    }

    [Fact]
    public async Task A_location_outside_what_the_deployment_allows_names_what_is_allowed()
    {
        var service = Service();

        var result = await service.CheckAsync("gs://crl.example.test");
        result.Succeeded.ShouldBeFalse();
        result.Message.ShouldContain("This deployment allows: gs://crl.example.test/staging");
        _buckets.Writes.ShouldBe(0);

        (await service.DescribeProblemAsync("gs://crl.example.test"))!.ShouldContain("gs://crl.example.test/staging");
        (await service.DescribeProblemAsync("C:/somewhere"))!.ShouldContain("This deployment allows");
        (await service.DescribeProblemAsync("gs://crl.example.test/staging/lab")).ShouldBeNull();
        (await service.DescribeProblemAsync("  ")).ShouldBeNull();
    }

    [Fact]
    public async Task A_bucket_that_refuses_the_write_says_which_step_failed()
    {
        _buckets.RefuseWrites = new IOException("no access");

        var result = await Service().CheckAsync("gs://crl.example.test/staging");

        result.Succeeded.ShouldBeFalse();
        result.Message.ShouldContain("could not write to gs://crl.example.test/staging/");
        result.Message.ShouldContain("no access");
    }

    [Fact]
    public async Task A_folder_location_is_written_and_left_clean()
    {
        var result = await Service(null, _folder).CheckAsync(Path.Combine(_folder, "lab"));

        result.Succeeded.ShouldBeTrue(result.Message);
        Directory.GetFiles(Path.Combine(_folder, "lab")).ShouldBeEmpty();
    }

    [Fact]
    public async Task The_allowed_locations_are_listed_and_buckets_only_is_noticed()
    {
        var buckets = await Service().GetAllowedAsync();
        (buckets.IsRestricted, buckets.BucketsOnly).ShouldBe((true, true));
        buckets.AllowedRoots.ShouldBe(["gs://crl.example.test/staging"]);

        (await Service(null, _folder, "gs://crl.example.test").GetAllowedAsync()).BucketsOnly.ShouldBeFalse();
    }

    [Fact]
    public async Task Nothing_to_test_and_no_right_to_test()
    {
        (await Service().CheckAsync(null)).Succeeded.ShouldBeFalse();
        await Should.ThrowAsync<OperatorAccessDeniedException>(() =>
            Service(TestOperators.With(Permission.Operate)).CheckAsync("gs://crl.example.test/staging"));
        _buckets.Writes.ShouldBe(0);
    }
}
