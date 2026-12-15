#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Common.ViewModels;
using Shouldly;

namespace Sigyll.Signing.Tests;

public class CertificateSummaryTextTests
{
    [Theory]
    [InlineData(null, "")]
    [InlineData("", "")]
    [InlineData("ABCD", "ABCD")]
    [InlineData("0123456789ABCDEF", "0123456789ABCDEF")]
    [InlineData("0123456789ABCDEF0123456789ABCDEF01234567", "01234567…01234567")]
    public void ShortThumbprint_KeepsBothEnds(string? thumbprint, string expected) =>
        CertificateSummaryText.ShortThumbprint(thumbprint).ShouldBe(expected);

    [Fact]
    public void ShortThumbprint_DropsSpacesAndColons() =>
        CertificateSummaryText.ShortThumbprint("01 23:45 67 89 AB CD EF 01 23 45 67 89 AB CD EF 01 23 45 67")
            .ShouldBe("01234567…01234567");

    [Theory]
    [InlineData(true, "Trusted")]
    [InlineData(false, "Untrusted")]
    public void ChainStatus_NamesTheResult(bool trusted, string expected) =>
        CertificateSummaryText.ChainStatus(trusted).ShouldBe(expected);

    [Fact]
    public void ChainStatus_WhenUnchecked_SaysNotChecked() =>
        CertificateSummaryText.ChainStatus(null).ShouldBe("Not checked");

    [Theory]
    [InlineData("classical CA above", false, true)]
    [InlineData(null, true, true)]
    [InlineData("", false, false)]
    [InlineData(null, false, false)]
    public void ShowMixedChain_UsesTheTreeWarningOrAChainLink(string? treeWarning, bool chainLinkWarns, bool expected) =>
        CertificateSummaryText.ShowMixedChain(treeWarning, chainLinkWarns).ShouldBe(expected);

    [Theory]
    [InlineData(CertificateStatus.Valid, "valid")]
    [InlineData(CertificateStatus.Expired, "expired")]
    [InlineData(CertificateStatus.Revoked, "revoked")]
    public void StatusLabel_NamesTheSummaryStates(CertificateStatus status, string expected) =>
        CertificateSummaryText.StatusLabel(status).ShouldBe(expected);

    [Fact]
    public void RoleStatusLabel_IncludesTheRoleAndTheStatus() =>
        CertificateSummaryText.RoleStatusLabel("RootCA", CertificateStatus.Expired)
            .ShouldBe("Root CA, expired");
}
