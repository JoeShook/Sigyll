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
    public async Task Browsing_stays_inside_the_allowed_folders()
    {
        var root = Path.GetFullPath(_folder);
        var lab = Directory.CreateDirectory(Path.Combine(root, "lab")).FullName;
        Directory.CreateDirectory(Path.Combine(lab, "crls"));
        Directory.CreateDirectory(Path.Combine(root, "another"));
        var service = Service(null, root);

        // Nothing named yet, somewhere outside, and a way out through "..": each starts at the allowed folder.
        foreach (var outside in new[] { null, "", Path.GetTempPath(), Path.Combine(lab, "..", ".."), "gs://crl.example.test" })
        {
            var start = await service.BrowseAsync(outside, Path.GetTempPath());
            start.Folder.ShouldBeNull();
            start.Parent.ShouldBeNull();
            start.Folders.ShouldBe([root]);
        }

        var top = await service.BrowseAsync(root, Path.GetTempPath());
        top.Folder.ShouldBe(root);
        top.Parent.ShouldBeNull();
        top.Folders.ShouldBe([Path.Combine(root, "another"), lab]);

        var inside = await service.BrowseAsync(lab, Path.GetTempPath());
        inside.Parent.ShouldBe(root);
        inside.Folders.ShouldBe([Path.Combine(lab, "crls")]);
    }

    [Fact]
    public async Task With_several_allowed_folders_up_from_one_leads_to_the_list_of_them()
    {
        var first = Directory.CreateDirectory(Path.Combine(_folder, "first")).FullName;
        var second = Directory.CreateDirectory(Path.Combine(_folder, "second")).FullName;
        var service = Service(null, first, second, Path.Combine(_folder, "not-there"));

        (await service.BrowseAsync(first, first)).Parent.ShouldBe(string.Empty);
        var list = await service.BrowseAsync(string.Empty, first);
        list.Folder.ShouldBeNull();
        list.Folders.ShouldBe([first, second]);
    }

    [Fact]
    public async Task Where_nothing_is_restricted_browsing_starts_at_the_folder_given_and_may_go_up()
    {
        var lab = Directory.CreateDirectory(Path.Combine(_folder, "lab")).FullName;
        var service = new PublishingLocationService(
            TestOperators.Full, PublishingPathPolicy.Unrestricted, PublishedFiles.Unrestricted);

        var start = await service.BrowseAsync(null, lab);
        start.Folder.ShouldBe(lab);
        start.Parent.ShouldBe(Path.GetFullPath(_folder));
    }

    [Fact]
    public async Task Browsing_needs_the_right_to_set_a_publishing_location()
    {
        Directory.CreateDirectory(_folder);
        await Should.ThrowAsync<OperatorAccessDeniedException>(() =>
            Service(TestOperators.With(Permission.View, Permission.Operate), _folder).BrowseAsync(_folder, _folder));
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
