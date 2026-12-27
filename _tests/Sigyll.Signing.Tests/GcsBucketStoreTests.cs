#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Google.Cloud.Storage.V1;
using Shouldly;
using Sigyll.Gcp;
using Xunit;

namespace Sigyll.Signing.Tests;

public class GcsBucketStoreTests
{
    [Fact]
    public async Task AClientThatCouldNotBeMade_IsTriedAgain_AndOnceMadeIsKept()
    {
        var attempts = 0;
        var client = new StorageClientBuilder { UnauthenticatedAccess = true }.Build();
        var store = new GcsBucketStore(() =>
        {
            attempts++;
            return attempts == 1
                ? Task.FromException<StorageClient>(new InvalidOperationException("Your default credentials were not found."))
                : Task.FromResult(client);
        });

        // Credentials are not there yet, as on an instance that is still starting.
        (await Should.ThrowAsync<InvalidOperationException>(store.ClientAsync)).Message.ShouldContain("credentials");

        // The failure was not kept: the next call makes the client, and later calls reuse it.
        (await store.ClientAsync()).ShouldBeSameAs(client);
        (await store.ClientAsync()).ShouldBeSameAs(client);
        attempts.ShouldBe(2);
    }

    [Theory]
    [InlineData("sigyll", null, true)]
    [InlineData("sigyll", "/secrets/key.json", false)]
    [InlineData(null, null, false)]
    [InlineData("", null, false)]
    public void OnCloudRun_TheServicesOwnAccountIsUsed_UnlessACredentialsFileIsNamed(string? service, string? file, bool expected)
    {
        var environment = new Dictionary<string, string?> { ["K_SERVICE"] = service, ["GOOGLE_APPLICATION_CREDENTIALS"] = file };

        GcsBucketStore.RunsOnCloudRun(name => environment.GetValueOrDefault(name)).ShouldBe(expected);
    }
}
