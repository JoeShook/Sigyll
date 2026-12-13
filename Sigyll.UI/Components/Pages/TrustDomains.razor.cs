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

namespace Sigyll.UI.Components.Pages;

public partial class TrustDomains
{
    [Inject] private TrustDomainService TrustDomainService { get; set; } = null!;
    [Inject] private NavigationManager Navigation { get; set; } = null!;
    [Inject] private KeyActionConfirmation KeyConfirmation { get; set; } = null!;
    [Inject] private IDialogService DialogService { get; set; } = null!;
    [Inject] private OperatorAccess Access { get; set; } = null!;

    [SupplyParameterFromQuery] public string? Action { get; set; }
    [SupplyParameterFromQuery] public int? Edit { get; set; }

    private List<TrustDomainViewModel> trustDomains = new();
    private bool addDialogHidden = true;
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
        await LoadTrustDomainsAsync();
        if (Action == "new")
        {
            ShowAddDialog();
        }
        else if (Edit.HasValue)
        {
            var target = trustDomains.FirstOrDefault(c => c.Id == Edit.Value);
            if (target != null)
                ShowEditDialog(target);
        }
    }

    private async Task LoadTrustDomainsAsync()
    {
        trustDomains = await TrustDomainService.GetAllAsync();
    }

    private void ShowAddDialog()
    {
        newTrustDomainName = string.Empty;
        newTrustDomainDescription = string.Empty;
        newTrustDomainExpiry = 7;
        newTrustDomainBaseUrls = new List<BaseUrlEntry>();
        addDialogHidden = false;
    }

    private async Task AddTrustDomainAsync()
    {
        if (string.IsNullOrWhiteSpace(newTrustDomainName)) return;

        var baseUrls = newTrustDomainBaseUrls
            .Where(e => !string.IsNullOrWhiteSpace(e.Value))
            .Select(e => (e.Value, (string?)e.PublishingBasePath))
            .ToList();

        await TrustDomainService.CreateAsync(newTrustDomainName, newTrustDomainDescription, baseUrls, newTrustDomainExpiry);
        addDialogHidden = true;
        await LoadTrustDomainsAsync();
    }

    // Impact confirmation dialog state
    private bool impactDialogHidden = true;
    private string impactDialogTitle = "Confirm";
    private string impactDialogMessage = string.Empty;
    private string impactDialogConfirmLabel = "Confirm";
    private List<ImpactItem>? impactDialogImpacts;
    private Func<Task>? impactDialogOnConfirm;
    private bool impactDialogBusy;

    private async Task DeleteTrustDomainAsync(TrustDomainViewModel trustDomain)
    {
        // Its certificates, and the private keys they hold, go with it: confirm before the dialog, not after it.
        if (trustDomain.TotalCertCount > 0 && !await KeyConfirmation.EnsureAsync()) return;
        var impacts = await TrustDomainService.GetDeletionImpactAsync(trustDomain.Id);
        impactDialogTitle = $"Delete trust domain '{trustDomain.Name}'?";
        impactDialogMessage = "All certificates, CRLs, and revocation records in this trust domain will be permanently deleted. This cannot be undone.";
        impactDialogConfirmLabel = "Delete Trust Domain";
        impactDialogImpacts = impacts;
        impactDialogOnConfirm = () => ConfirmDeleteTrustDomainAsync(trustDomain.Id);
        impactDialogBusy = false;
        impactDialogHidden = false;
    }

    private async Task ConfirmDeleteTrustDomainAsync(int trustDomainId)
    {
        await TrustDomainService.DeleteAsync(trustDomainId);
        await LoadTrustDomainsAsync();
    }

    private async Task OnImpactDialogConfirmAsync()
    {
        if (impactDialogOnConfirm == null) return;
        impactDialogBusy = true;
        StateHasChanged();
        try
        {
            await impactDialogOnConfirm();
        }
        finally
        {
            impactDialogHidden = true;
            impactDialogBusy = false;
        }
    }

    private void OnImpactDialogCancel() => impactDialogHidden = true;

    private void ShowEditDialog(TrustDomainViewModel trustDomain)
    {
        editTrustDomainId = trustDomain.Id;
        editTrustDomainName = trustDomain.Name;
        editTrustDomainDescription = trustDomain.Description ?? string.Empty;
        editTrustDomainExpiry = trustDomain.CrlValidityDays;
        editTrustDomainBaseUrls = trustDomain.BaseUrls
            .Select(u => new BaseUrlEntry { Value = u.Url, PublishingBasePath = u.PublishingBasePath ?? string.Empty })
            .ToList();
        editRequireHardwareKeys = editOriginalRequireHardwareKeys = trustDomain.RequireHardwareKeys;
        editNonHardwareCaKeyCount = trustDomain.NonHardwareCaKeyCount;
        editPqcChainPolicy = editOriginalPqcChainPolicy = trustDomain.PqcChainPolicy;
        editDialogHidden = false;
    }

    private async Task SaveEditAsync()
    {
        if (string.IsNullOrWhiteSpace(editTrustDomainName)) return;

        var baseUrls = editTrustDomainBaseUrls
            .Where(e => !string.IsNullOrWhiteSpace(e.Value))
            .Select(e => (e.Value, (string?)e.PublishingBasePath))
            .ToList();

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

        editDialogHidden = true;
        await LoadTrustDomainsAsync();
    }

    private void NavigateToExplorer(int trustDomainId)
    {
        Navigation.NavigateTo($"/explorer/{trustDomainId}");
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
