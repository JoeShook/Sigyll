#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.UI.Keyboard;

/// <summary>
/// Ids and names for keyboard navigation on the Trust Domains page. Entry dialogs
/// (<c>dialog-entry-</c>) ask before discarding edits. Confirmation dialogs (<c>dialog-confirm-</c>)
/// close on Escape without a second prompt, and Escape never confirms them.
/// </summary>
public static class TrustDomainDialogs
{
    public const string Password = "dialog-entry-password";
    public const string Import = "dialog-entry-import";
    public const string P12 = "dialog-entry-p12";
    public const string Move = "dialog-entry-move";
    public const string Issue = "dialog-entry-issue";
    public const string DirectPair = "dialog-entry-direct-pair";
    public const string Resign = "dialog-entry-resign";
    public const string San = "dialog-entry-san";
    public const string Csr = "dialog-entry-csr";
    public const string Crl = "dialog-entry-crl";
    public const string AddDomain = "dialog-entry-add-domain";
    public const string EditDomain = "dialog-entry-edit-domain";
    public const string Export = "dialog-entry-export";
    public const string ZipImport = "dialog-entry-zip";
    public const string VaultExport = "dialog-entry-vault-export";
    public const string VaultBackup = "dialog-entry-vault-backup";
    public const string VaultUpdate = "dialog-entry-vault-update";

    public const string CaSelect = "dialog-confirm-ca";
    public const string Revoke = "dialog-confirm-revoke";
    public const string Folder = "dialog-confirm-folder";
    public const string Impact = "dialog-confirm-impact";
    public const string Discard = "dialog-confirm-discard";

    public static readonly IReadOnlyList<string> All =
    [
        Password, Import, P12, Move, Issue, DirectPair, Resign, San, Csr, Crl,
        AddDomain, EditDomain, Export, ZipImport, VaultExport, VaultBackup, VaultUpdate,
        CaSelect, Revoke, Folder, Impact, Discard,
    ];

    public static bool IsEntry(string? id) =>
        id != null && id.StartsWith("dialog-entry-", StringComparison.Ordinal);

    public static bool IsConfirmation(string? id) =>
        id != null && id.StartsWith("dialog-confirm-", StringComparison.Ordinal);
}

public enum TreeNodeKind
{
    TrustDomain,
    Certificate,
    Crl,
}

/// <summary>A tree row identified the way the Trust Domains page names it in the DOM.</summary>
public readonly record struct TreeNodeId(TreeNodeKind Kind, int Id, string Thumbprint);

/// <summary>Element ids and the shortcut names advertised on the Trust Domains page.</summary>
public static class TrustDomainTree
{
    public const string RegionId = "explorer-tree-scroll";
    public const string DetailId = "cert-detail-panel";
    public const string HintId = "tree-key-hint";
    public const string ContextMenuId = "tree-context-menu";
    public const string ContextAnchorId = "tree-context-anchor";

    public const string ToDetailsKeys = "Alt+ArrowRight";
    public const string ToTreeKeys = "Alt+ArrowLeft";
    public const string ContextMenuKeys = "Shift+F10";

    public static bool TryParse(string? elementId, out TreeNodeId node)
    {
        node = default;
        if (string.IsNullOrEmpty(elementId))
            return false;

        if (elementId.StartsWith("tree-td-", StringComparison.Ordinal))
        {
            if (!int.TryParse(elementId["tree-td-".Length..], out var id))
                return false;
            node = new TreeNodeId(TreeNodeKind.TrustDomain, id, "");
            return true;
        }

        if (elementId.StartsWith("tree-crl-", StringComparison.Ordinal))
        {
            if (!int.TryParse(elementId["tree-crl-".Length..], out var id))
                return false;
            node = new TreeNodeId(TreeNodeKind.Crl, id, "");
            return true;
        }

        const string certificatePrefix = "tree-";
        if (elementId.StartsWith(certificatePrefix, StringComparison.Ordinal)
            && elementId.Length > certificatePrefix.Length)
        {
            node = new TreeNodeId(TreeNodeKind.Certificate, 0, elementId[certificatePrefix.Length..]);
            return true;
        }

        return false;
    }
}
