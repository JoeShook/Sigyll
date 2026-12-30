#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Components;
using Microsoft.FluentUI.AspNetCore.Components;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services;
using Sigyll.Common.ViewModels;
using Sigyll.UI.Security;

namespace Sigyll.UI.Components.Shared;

public partial class TrustDomainEditor
{
    [Inject] private TrustDomainService TrustDomainService { get; set; } = null!;
    [Inject] private OperatorAccess Access { get; set; } = null!;
    [Inject] private Sigyll.Common.Services.Publishing.PublishingLocationService PublishingLocations { get; set; } = null!;

    // Why a publishing path stopped the save; a trust domain is not saved pointing somewhere Sigyll can't publish.
    private string? publishingError;

    private async Task<bool> PublishingPathsAreUsableAsync(IEnumerable<BaseUrlEntry> entries)
    {
        publishingError = null;
        foreach (var entry in entries.Where(e => !string.IsNullOrWhiteSpace(e.Value)))
        {
            publishingError = await PublishingLocations.DescribeProblemAsync(entry.PublishingBasePath);
            if (publishingError != null) return false;
        }
        return true;
    }

    /// <summary>Raised with the new trust domain's id once it has been created.</summary>
    [Parameter] public EventCallback<int> OnAdded { get; set; }

    /// <summary>Raised with the trust domain's id once its changes have been saved.</summary>
    [Parameter] public EventCallback<int> OnSaved { get; set; }

    private bool addDialogHidden = true;
    private string? editTrustDomainPublicId;
    private string newTrustDomainName = string.Empty;
    private string newTrustDomainDescription = string.Empty;
    private int newTrustDomainExpiry = 7;
    private List<BaseUrlEntry> newTrustDomainBaseUrls = new();

    // Edit dialog
    private bool editDialogHidden = true;
    private int editTrustDomainId;
    private string editTrustDomainName = string.Empty;
    private string editTrustDomainDescription = string.Empty;
    private int editTrustDomainExpiry = 7;
    private List<BaseUrlEntry> editTrustDomainBaseUrls = new();
    private bool editRequireHardwareKeys;
    private bool editOriginalRequireHardwareKeys;
    private int editNonHardwareCaKeyCount;
    private PqcChainPolicy editPqcChainPolicy;
    private PqcChainPolicy editOriginalPqcChainPolicy;
    private bool editApiSoftwareP12;
    private bool editApiP12IncludesRoot = true;
    private IReadOnlyList<AdoptedFrameworkViewModel> editFrameworks = [];

    /// <summary>Stands for "no CA chosen" in the list; a real CA never has id 0.</summary>
    private static readonly OrderIssuerChoice NoOrderIssuer = new() { Name = "Not chosen" };
    private List<OrderIssuerChoice> orderIssuerChoices = [];
    private OrderIssuerChoice editOrderIssuer = NoOrderIssuer;
    private int? editOriginalOrderIssuerId;

    /// <summary>The choice is shown only where there is one to make, or one was made.</summary>
    private bool showOrderIssuer;

    /// <summary>With nothing chosen, whether orders would be refused: see <see cref="TrustDomainViewModel.OrdersNeedAnIssuer"/>.</summary>
    private bool OrdersNeedAnIssuer
    {
        get
        {
            if (editOrderIssuer != NoOrderIssuer) return false;
            var intermediates = orderIssuerChoices.Count(c => c.IsIntermediate);
            return intermediates > 1 || (intermediates == 0 && orderIssuerChoices.Count > 2);
        }
    }
    private TrustDomainProfilesSection offeredProfiles = null!;
    private TrustDomainRecipesSection offeredRecipes = null!;
    private TrustDomainFrameworksSection frameworks = null!;

    private static readonly PqcChainPolicy[] PqcChainPolicies = [PqcChainPolicy.Off, PqcChainPolicy.Warn, PqcChainPolicy.Require];

    private bool PqcHardwareConflict => editRequireHardwareKeys && editPqcChainPolicy == PqcChainPolicy.Require;

    private static string DescribePqcChainPolicy(PqcChainPolicy policy) => policy switch
    {
        PqcChainPolicy.Warn => "Warn: issue it, warn the operator and record it in the audit trail",
        PqcChainPolicy.Require => "Refuse: the whole chain must be post-quantum",
        _ => "Allow (no check)",
    };

    // Folder browser
    private bool folderBrowserHidden = true;
    private string appBasePath = Directory.GetCurrentDirectory();
    private string folderBrowserCurrentPath = string.Empty;
    private string? folderBrowserSelectedSubdir;
    private List<string> folderBrowserSubdirectories = new();
    private bool folderBrowserUseRelative = true;
    private BaseUrlEntry? folderBrowserTarget;

    private string folderBrowserDisplayPath
    {
        get
        {
            var selected = folderBrowserSelectedSubdir ?? folderBrowserCurrentPath;
            if (string.IsNullOrEmpty(selected)) return string.Empty;
            if (folderBrowserUseRelative)
                return Path.GetRelativePath(appBasePath, selected);
            return selected;
        }
    }

    protected override async Task OnInitializedAsync()
    {
        await Access.LoadAsync();
    }

    /// <summary>Opens the Add dialog, empty.</summary>
    public void ShowAdd()
    {
        newTrustDomainName = string.Empty;
        newTrustDomainDescription = string.Empty;
        newTrustDomainExpiry = 7;
        newTrustDomainBaseUrls = new List<BaseUrlEntry>();
        publishingError = null;
        addDialogHidden = false;
        StateHasChanged();
    }

    private async Task AddTrustDomainAsync()
    {
        if (string.IsNullOrWhiteSpace(newTrustDomainName)) return;
        if (!await PublishingPathsAreUsableAsync(newTrustDomainBaseUrls)) return;

        var baseUrls = newTrustDomainBaseUrls
            .Where(e => !string.IsNullOrWhiteSpace(e.Value))
            .Select(e => (e.Value, (string?)e.PublishingBasePath))
            .ToList();

        var created = await TrustDomainService.CreateAsync(newTrustDomainName, newTrustDomainDescription, baseUrls, newTrustDomainExpiry);
        addDialogHidden = true;
        await OnAdded.InvokeAsync(created.Id);
    }

    /// <summary>Opens the Edit dialog with the trust domain's current settings.</summary>
    public void ShowEdit(TrustDomainViewModel trustDomain)
    {
        editTrustDomainId = trustDomain.Id;
        editTrustDomainPublicId = trustDomain.PublicId;
        editTrustDomainName = trustDomain.Name;
        editTrustDomainDescription = trustDomain.Description ?? string.Empty;
        editTrustDomainExpiry = trustDomain.CrlValidityDays;
        editTrustDomainBaseUrls = trustDomain.BaseUrls
            .Select(u => new BaseUrlEntry { Value = u.Url, PublishingBasePath = u.PublishingBasePath ?? string.Empty })
            .ToList();
        editRequireHardwareKeys = editOriginalRequireHardwareKeys = trustDomain.RequireHardwareKeys;
        editNonHardwareCaKeyCount = trustDomain.NonHardwareCaKeyCount;
        editPqcChainPolicy = editOriginalPqcChainPolicy = trustDomain.PqcChainPolicy;
        editApiSoftwareP12 = trustDomain.ApiSoftwareP12;
        editApiP12IncludesRoot = trustDomain.ApiP12IncludesRoot;
        editFrameworks = trustDomain.Frameworks;
        // A chosen CA that can no longer sign is not in the list, so the list falls back to "Not chosen".
        orderIssuerChoices = [NoOrderIssuer, .. trustDomain.OrderIssuers];
        editOriginalOrderIssuerId = trustDomain.OrderIssuingCaId;
        showOrderIssuer = trustDomain.OrdersNeedAnIssuer || trustDomain.OrderIssuingCaId != null;
        editOrderIssuer = trustDomain.OrderIssuers.FirstOrDefault(c => c.Id == trustDomain.OrderIssuingCaId) ?? NoOrderIssuer;
        publishingError = null;
        editDialogHidden = false;
        StateHasChanged();
    }

    private async Task SaveEditAsync()
    {
        if (string.IsNullOrWhiteSpace(editTrustDomainName)) return;
        if (!await PublishingPathsAreUsableAsync(editTrustDomainBaseUrls)) return;
        // A framework's settings that it would refuse are shown where they are typed; nothing is saved until they are right.
        if (Access.CanAdminister && frameworks.Problem() is not null) return;

        var baseUrls = editTrustDomainBaseUrls
            .Where(e => !string.IsNullOrWhiteSpace(e.Value))
            .Select(e => (e.Value, (string?)e.PublishingBasePath))
            .ToList();

        // First, because it can be refused (a conflict, say): the dialog then stays open with the reason under
        // Frameworks, and nothing else was saved either.
        if (Access.CanAdminister && !await frameworks.SaveAsync()) return;
        await TrustDomainService.UpdateAsync(editTrustDomainId, editTrustDomainName, editTrustDomainDescription, baseUrls, editTrustDomainExpiry);
        if (PqcHardwareConflict) return;

        // The HSM rule and a required post-quantum chain can't both be on, so relax one before tightening the other.
        var hardwareChanged = editRequireHardwareKeys != editOriginalRequireHardwareKeys;
        if (hardwareChanged && !editRequireHardwareKeys)
            await TrustDomainService.SetRequireHardwareKeysAsync(editTrustDomainId, false);
        if (editPqcChainPolicy != editOriginalPqcChainPolicy)
            await TrustDomainService.SetPqcChainPolicyAsync(editTrustDomainId, editPqcChainPolicy);
        if (hardwareChanged && editRequireHardwareKeys)
            await TrustDomainService.SetRequireHardwareKeysAsync(editTrustDomainId, true);
        if (Access.CanAdminister)
            await TrustDomainService.SetApiSoftwareP12Async(
                editTrustDomainId, editApiSoftwareP12, editApiP12IncludesRoot);
        var orderIssuerId = editOrderIssuer == NoOrderIssuer ? (int?)null : editOrderIssuer.Id;
        if (Access.CanAdminister && orderIssuerId != editOriginalOrderIssuerId)
            await TrustDomainService.SetOrderIssuingCaAsync(editTrustDomainId, orderIssuerId);
        if (Access.CanAdminister)
        {
            await offeredProfiles.SaveAsync();
            await offeredRecipes.SaveAsync();
        }

        editDialogHidden = true;
        await OnSaved.InvokeAsync(editTrustDomainId);
    }

    // --- Folder Browser ---

    private void ShowFolderBrowser(BaseUrlEntry target)
    {
        folderBrowserTarget = target;
        folderBrowserUseRelative = true;

        if (!string.IsNullOrWhiteSpace(target.PublishingBasePath))
        {
            var resolved = Path.IsPathRooted(target.PublishingBasePath)
                ? target.PublishingBasePath
                : Path.GetFullPath(Path.Combine(appBasePath, target.PublishingBasePath));
            folderBrowserCurrentPath = Directory.Exists(resolved) ? resolved : appBasePath;
        }
        else
        {
            folderBrowserCurrentPath = appBasePath;
        }

        folderBrowserSelectedSubdir = null;
        LoadSubdirectories();
        folderBrowserHidden = false;
    }

    private void LoadSubdirectories()
    {
        try
        {
            folderBrowserSubdirectories = Directory.GetDirectories(folderBrowserCurrentPath)
                .OrderBy(d => Path.GetFileName(d), StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
        catch
        {
            folderBrowserSubdirectories = new();
        }
    }

    private void FolderBrowserNavigateUp()
    {
        var parent = Directory.GetParent(folderBrowserCurrentPath);
        if (parent != null)
        {
            folderBrowserCurrentPath = parent.FullName;
            folderBrowserSelectedSubdir = null;
            LoadSubdirectories();
        }
    }

    private void FolderBrowserSelectDir(string dir)
    {
        folderBrowserSelectedSubdir = dir;
    }

    private void FolderBrowserNavigateInto(string dir)
    {
        folderBrowserCurrentPath = dir;
        folderBrowserSelectedSubdir = null;
        LoadSubdirectories();
    }

    private void FolderBrowserConfirm()
    {
        if (folderBrowserTarget == null) return;

        var selected = folderBrowserSelectedSubdir ?? folderBrowserCurrentPath;
        folderBrowserTarget.PublishingBasePath = folderBrowserUseRelative
            ? Path.GetRelativePath(appBasePath, selected)
            : selected;

        folderBrowserHidden = true;
    }

    private class BaseUrlEntry
    {
        public string Value { get; set; } = string.Empty;
        public string PublishingBasePath { get; set; } = string.Empty;
    }
}
