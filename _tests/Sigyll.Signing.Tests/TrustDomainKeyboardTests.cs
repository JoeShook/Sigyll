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
using Sigyll.UI.Keyboard;

namespace Sigyll.Signing.Tests;

public class TrustDomainKeyboardTests
{
    [Fact]
    public void DialogIds_AreUnique_AndSayWhetherEscapePrompts()
    {
        TrustDomainDialogs.All.Distinct().Count().ShouldBe(TrustDomainDialogs.All.Count);

        TrustDomainDialogs.IsEntry(TrustDomainDialogs.AddDomain).ShouldBeTrue();
        TrustDomainDialogs.IsEntry(TrustDomainDialogs.EditDomain).ShouldBeTrue();
        TrustDomainDialogs.IsEntry(TrustDomainDialogs.Issue).ShouldBeTrue();
        TrustDomainDialogs.IsEntry(TrustDomainDialogs.Password).ShouldBeTrue();
        TrustDomainDialogs.IsEntry(TrustDomainDialogs.P12).ShouldBeTrue();
        TrustDomainDialogs.IsEntry(TrustDomainDialogs.ZipImport).ShouldBeTrue();
        TrustDomainDialogs.IsEntry(TrustDomainDialogs.Import).ShouldBeTrue();

        TrustDomainDialogs.IsConfirmation(TrustDomainDialogs.Revoke).ShouldBeTrue();
        TrustDomainDialogs.IsConfirmation(TrustDomainDialogs.Impact).ShouldBeTrue();
        TrustDomainDialogs.IsConfirmation(TrustDomainDialogs.Discard).ShouldBeTrue();
        TrustDomainDialogs.IsConfirmation(TrustDomainDialogs.CaSelect).ShouldBeTrue();
        TrustDomainDialogs.IsConfirmation(TrustDomainDialogs.Folder).ShouldBeTrue();

        TrustDomainDialogs.IsEntry(TrustDomainDialogs.Revoke).ShouldBeFalse();
        TrustDomainDialogs.IsConfirmation(TrustDomainDialogs.Issue).ShouldBeFalse();
        TrustDomainDialogs.IsEntry(null).ShouldBeFalse();
        TrustDomainDialogs.IsConfirmation("dialog-other").ShouldBeFalse();

        TrustDomainDialogs.All.Where(TrustDomainDialogs.IsEntry).Count()
            .ShouldBe(TrustDomainDialogs.All.Count - TrustDomainDialogs.All.Where(TrustDomainDialogs.IsConfirmation).Count());
    }

    [Theory]
    [InlineData("tree-td-12", TreeNodeKind.TrustDomain, 12, "")]
    [InlineData("tree-crl-4", TreeNodeKind.Crl, 4, "")]
    [InlineData("tree-ABCDEF", TreeNodeKind.Certificate, 0, "ABCDEF")]
    public void TreeIds_NameTheRow(string elementId, TreeNodeKind kind, int id, string thumbprint)
    {
        TrustDomainTree.TryParse(elementId, out var node).ShouldBeTrue();
        node.Kind.ShouldBe(kind);
        node.Id.ShouldBe(id);
        node.Thumbprint.ShouldBe(thumbprint);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("tree-")]
    [InlineData("tree-td-")]
    [InlineData("tree-td-nope")]
    [InlineData("tree-crl-")]
    [InlineData("tree-crl-x")]
    [InlineData("menu-1")]
    public void TreeIds_RejectAnythingElse(string? elementId)
    {
        TrustDomainTree.TryParse(elementId, out _).ShouldBeFalse();
    }

    [Fact]
    public void Shortcuts_AreTheOnesThePageAdvertises()
    {
        TrustDomainTree.ToDetailsKeys.ShouldBe("Alt+ArrowRight");
        TrustDomainTree.ToTreeKeys.ShouldBe("Alt+ArrowLeft");
        TrustDomainTree.ContextMenuKeys.ShouldBe("Shift+F10");
        TrustDomainTree.RegionId.ShouldBe("explorer-tree-scroll");
        TrustDomainTree.DetailId.ShouldBe("cert-detail-panel");
    }
}
