#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Shouldly;
using Sigyll.Common.Security;

namespace Sigyll.Signing.Tests;

/// <summary>When an operator counts as having confirmed it's them, for exporting or destroying a private key.</summary>
public class RecentVerificationTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 11, 12, 0, 0, TimeSpan.Zero);

    private static OperatorIdentity Operator(DateTimeOffset? verifiedAt) =>
        new("op@example.test", new HashSet<Permission> { Permission.ExportKeys }, VerifiedAt: verifiedAt);

    [Fact]
    public void AConfirmationCountsForFiveMinutes()
    {
        RecentVerification.IsRecent(Operator(Now - TimeSpan.FromMinutes(4)), Now).ShouldBeTrue();
        RecentVerification.IsRecent(Operator(Now - RecentVerification.Window), Now).ShouldBeTrue();
        RecentVerification.IsRecent(Operator(Now - RecentVerification.Window - TimeSpan.FromSeconds(1)), Now).ShouldBeFalse();
    }

    [Fact]
    public void NeverConfirmed_OrStampedInTheFuture_DoesNotCount()
    {
        RecentVerification.IsRecent(Operator(null), Now).ShouldBeFalse();
        RecentVerification.IsRecent(Operator(Now + TimeSpan.FromMinutes(10)), Now).ShouldBeFalse();
    }

    [Fact]
    public void BackgroundWorkAndMachineClients_AreNotAsked()
    {
        RecentVerification.IsRecent(OperatorIdentity.System("scheduler", Permission.ExportKeys), Now).ShouldBeTrue();
    }

    [Fact]
    public void TheSessionClaim_IsReadIntoTheOperator()
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.Name, "op@example.test"),
            new Claim(ClaimTypes.Role, SigyllRoles.KeyCustodian),
            RecentVerification.CreateClaim(Now),
        ], "test"));

        OperatorIdentity.FromPrincipal(principal).VerifiedAt.ShouldBe(Now);
        OperatorIdentity.FromPrincipal(new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.Name, "op@example.test")], "test"))).VerifiedAt.ShouldBeNull();
    }

    [Fact]
    public async Task TheDemand_RefusesAnOperatorWhoHasNotConfirmed()
    {
        var stale = TestOperators.As(Operator(DateTimeOffset.UtcNow - TimeSpan.FromMinutes(10)));
        await Should.ThrowAsync<OperatorVerificationRequiredException>(() => stale.DemandRecentVerificationAsync().AsTask());

        var fresh = TestOperators.As(Operator(DateTimeOffset.UtcNow));
        (await fresh.DemandRecentVerificationAsync()).Name.ShouldBe("op@example.test");
    }
}
