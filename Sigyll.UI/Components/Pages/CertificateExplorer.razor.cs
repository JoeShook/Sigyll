#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Forms;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.FluentUI.AspNetCore.Components;
using Microsoft.JSInterop;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Publishing;
using Sigyll.Common.Services.Export;
using Sigyll.Common.Services.Pqc;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.Services.Signing;
using Sigyll.Common.Validators;
using Sigyll.Common.ViewModels;
using Sigyll.UI.Keyboard;
using Sigyll.UI.Services;
using Sigyll.Vault;
using Sigyll.Common.Security;
using Sigyll.UI.Security;

namespace Sigyll.UI.Components.Pages;

public partial class CertificateExplorer : IDisposable
{
    [Parameter] public int TrustDomainId { get; set; }
    [SupplyParameterFromQuery(Name = "thumbprint")] public string? SelectedThumbprint { get; set; }

    /// <summary>
    /// What to reopen on arrival. For the selected certificate: <c>p12</c> or <c>delete</c>, after the operator has
    /// confirmed it's them (<see cref="KeyActionConfirmation"/>) and come back. For the trust domain:
    /// <c>delete-trust-domain</c>, after the same. With no trust domain: <c>add-trust-domain</c> opens the Add dialog.
    /// </summary>
    [SupplyParameterFromQuery(Name = "then")] public string? ThenAction { get; set; }

    // Set by the layout: a phone-width screen, where the tree goes above the details.
    [CascadingParameter(Name = "NarrowScreen")] public bool NarrowScreen { get; set; }

    [Inject] private IDbContextFactory<SigyllDbContext> DbFactory { get; set; } = null!;
    [Inject] private CertificateParsingService ParsingService { get; set; } = null!;
    [Inject] private IToastService ToastService { get; set; } = null!;
    [Inject] private IDialogService DialogService { get; set; } = null!;
    [Inject] private Asn1ParsingService Asn1Parser { get; set; } = null!;
    [Inject] private CrlImportService CrlImporter { get; set; } = null!;
    [Inject] private ChainValidationService ChainValidator { get; set; } = null!;
    [Inject] private CertificateIssuanceService IssuanceService { get; set; } = null!;
    [Inject] private CertificateExportService ExportService { get; set; } = null!;
    [Inject] private CertificateManagementService ManagementService { get; set; } = null!;
    [Inject] private CertificateSearchService CertificateSearch { get; set; } = null!;
    [Inject] private CertificatePublishingService PublishingService { get; set; } = null!;
    [Inject] private CertificateImportService ImportService { get; set; } = null!;
    [Inject] private ISigningProvider SigningProvider { get; set; } = null!;
    [Inject] private VaultTransitSigningProvider VaultTransitProvider { get; set; } = null!;
    [Inject] private IOptions<SigningProviderOptions> SigningOptions { get; set; } = null!;
    [Inject] private IHttpClientFactory HttpClientFactory { get; set; } = null!;
    [Inject] private IJSRuntime JS { get; set; } = null!;
    [Inject] private NavigationManager Navigation { get; set; } = null!;
    [Inject] private CrlGenerationService CrlGenService { get; set; } = null!;
    [Inject] private CsrGenerationService CsrGenService { get; set; } = null!;
    [Inject] private TimeDisplayService TimeDisplay { get; set; } = null!;
    [Inject] private IssuancePasswordCache PasswordCache { get; set; } = null!;
    [Inject] private OperatorAccess Access { get; set; } = null!;
    [Inject] private KeyActionConfirmation KeyConfirmation { get; set; } = null!;
    [Inject] private VaultExportService VaultExport { get; set; } = null!;
    [Inject] private TrustDomainService TrustDomainService { get; set; } = null!;

    // Tree state
    private List<TrustDomainOption> trustDomainList = new();
    private int trustDomainListVersion;
    private TrustDomainOption? selectedTrustDomain;
    private string selectedTrustDomainName = string.Empty;
    private List<CertificateChainNodeViewModel> treeNodes = new();

    // The trust domain is the tree's top node: its settings and counts, and whether it is what the details panel shows.
    private TrustDomainViewModel? trustDomainDetails;
    private bool trustDomainSelected;
    private Shared.TrustDomainEditor trustDomainEditor = null!;
    private Shared.TreeImportDialog treeImportDialog = null!;

    private async Task OnTreeImportedAsync(Sigyll.Common.Services.Transfer.TreeImportResult result)
    {
        await LoadTrustDomainListAsync();
        showDropZone = false;
        if (result.TrustDomainId != TrustDomainId)
        {
            await OnTrustDomainSelected(trustDomainList.FirstOrDefault(c => c.Id == result.TrustDomainId));
            return;
        }

        // The list was reloaded: point the picker at this trust domain's new entry, as after a save.
        selectedTrustDomain = trustDomainList.FirstOrDefault(c => c.Id == TrustDomainId);
        await LoadTrustDomainTreeAsync(TrustDomainId);
    }
    private bool pendingAddTrustDomain;
    private const string TrustDomainNodeIdPrefix = "tree-td-";
    private string TrustDomainNodeId => $"{TrustDomainNodeIdPrefix}{TrustDomainId}";
    private static string TrustDomainNodeKey(int trustDomainId) => $"TrustDomain:{trustDomainId}";

    // Tree filter
    private bool treeFilterExpanded;
    private string treeFilterText = string.Empty;
    private TreeStatusFilterOption selectedTreeStatusFilter = new("All", null);
    private static readonly List<TreeStatusFilterOption> treeStatusFilterOptions = new()
    {
        new("All", null),
        new("Valid", CertificateStatus.Valid),
        new("Expiring", CertificateStatus.Expiring),
        new("Expired", CertificateStatus.Expired),
        new("Revoked", CertificateStatus.Revoked),
        new("Untrusted", CertificateStatus.Untrusted),
        new("Superseded CA", CertificateStatus.Stale),
        new("CRLs only", null, "CRL"),
    };
    private HashSet<CertificateChainNodeViewModel> visibleNodes = new();
    private int visibleNodeCount;
    private int totalNodeCount;
    private bool IsTreeFilterActive =>
        !string.IsNullOrWhiteSpace(treeFilterText)
        || selectedTreeStatusFilter.Value != null
        || selectedTreeStatusFilter.RoleOnly != null;

    private CertificateChainNodeViewModel? selectedNode;
    private X509Certificate2? selectedCert;
    private Asn1Node? asn1Root;
    private CrlViewModel? selectedCrl;
    private ChainValidationResult? chainValidation;
    private bool selectedNodeHasPrivateKey;
    private bool selectedNodeHasRemoteKey;
    private bool selectedNodeCanSign => selectedNodeHasPrivateKey || selectedNodeHasRemoteKey;
    private bool selectedNodeAutoRenew = true;
    private bool selectedNodeBackupExcluded;
    private bool isGeneratingCrl;
    private bool isPublishingAia;
    private bool crlOverrideDialogHidden = true;
    private DateTime? crlOverrideNextUpdate;
    private List<string> subjectAltNames = new();
    private FluentTreeItem? selectedTreeItem;
    private int treeVersion;
    private bool isLoadingTree;

    private const string TreeScrollId = "explorer-tree-scroll";

    /// <summary>The trust domain the tree shows; reloading the same one keeps the scroll position.</summary>
    private int loadedTreeTrustDomainId;
    // The trust domain this page last opened (0: the list), to tell when the address names another.
    private int shownTrustDomainId;
    private bool addressWatched;

    /// <summary>The scroll position to restore once a reloaded tree has rendered.</summary>
    private double? pendingTreeScrollTop;

    /// <summary>The tree's CA nodes the operator collapsed (by <see cref="NodeKey"/>); every other one opens expanded.</summary>
    private HashSet<string> collapsedNodes = new();

    /// <summary>Whether the filter remembered in this browser has been applied yet.</summary>
    private bool treeFilterRestored;

    /// <summary>Set after a trust domain's tree loads: start saving its scroll position as the operator scrolls.</summary>
    private bool pendingScrollTracking;
    private bool isRevalidating;
    private bool isValidatingOnline;
    private bool pendingHighlight;
    private Dictionary<string, ChainValidationResult> trustDomainValidations = new();

    // Rename state
    private bool isRenaming;
    private string renamingValue = string.Empty;

    // Import state
    private bool showDropZone;
    private string? importError;
    private List<string> importErrors = new();

    // Files that were already present: what each one is and where, shown in the import area.
    private List<(string Message, CertificateLocation Location)> alreadyPresent = new();

    // The certificate the last refused import named as already present elsewhere, for "Show it".
    private CertificateLocation? refusedExisting;
    private bool isImportingBatch;
    private int importProgress;
    private int importTotal;
    private FluentInputFile? fileInput;
    private InputFile? folderInput;
    private Queue<(byte[] Bytes, string FileName)> pendingPasswordQueue = new();

    // Password dialog
    private bool passwordDialogHidden = true;
    private string pfxPassword = string.Empty;
    private string? passwordError;
    private string pendingFileName = string.Empty;
    private byte[]? pendingFileBytes;

    // Move dialog
    private bool moveDialogHidden = true;
    private TrustDomainOption? moveTargetTrustDomain;

    // Confirm dialog
    private bool confirmDialogHidden = true;
    private ParsedCertificate? parsedCert;
    private string importName = string.Empty;
    private string? chainMatchDescription;
    private int? matchedParentCaId;

    // CA selection dialog (for unmatched certs)
    private bool caSelectDialogHidden = true;
    private List<CaSelectOption> availableCas = new();
    private CaSelectOption? selectedCaForAssignment;
    private ParsedCertificate? pendingCaSelectParsed;
    private Queue<(byte[] Bytes, string FileName, string? Password)> pendingCaSelectQueue = new();

    // Issuance dialog
    private bool issuanceDialogHidden = true;
    private bool isIssuing;
    private int? issuingCaIdForIssuance;
    private string? issuingCaNameForIssuance;
    private DateTime? issuingCaNotAfter;
    private List<CertificateProfile> availableProfiles = new();
    private IReadOnlyCollection<SanType> optionalSanTypes = [];
    private CertificateProfile? selectedProfile;
    // The key to make, when the profile allows more than its default; null makes the default.
    private string? issuanceKeyAlgorithm;
    private string issuanceSubjectDn = string.Empty;
    private string issuanceCertName = string.Empty;
    private DateTime? issuanceNotBeforeNullable = DateTime.UtcNow;
    private DateTime? issuanceNotAfterNullable = DateTime.UtcNow.AddYears(1);
    private List<IssuanceSanEntry> issuanceSans = new();
    private List<SanList> profileSanLists = new();
    private bool sanPickerDialogHidden = true;
    private SanList? sanListForPicker;
    private List<SanListPickerItem> sanPickerItems = new();
    private bool sanPickerSelectAll;
    private string issuancePfxPassword = string.Empty;
    private bool rememberIssuancePassword;
    private string issuanceKeyStorage = "local";
    private List<string> availableKeyStorageProviders = new() { "local" };
    private bool isRenewMode;
    // True from opening a renew/re-key dialog until OnProfileSelected has copied the old certificate's subject and
    // SANs in. After that the operator's edits stand, even when the profile picker reports a selection again.
    private bool renewalSeedPending;
    // Renew and re-key keep the certificate's identity: the subject and SANs are shown but cannot be edited, and
    // the profile list holds only profiles that issue the same kind of certificate (RenewalIdentity).
    private bool IdentityLocked => isRenewMode;
    private bool noCompatibleRenewalProfile;
    private int? renewalOfCertificateId;
    private int selectedNodeVersion = 1;
    private string? selectedNodeRenewalOfName;
    private string? selectedNodeProfileName;
    private CertificateOrigin? selectedNodeOrigin;
    private List<IssuanceSanEntry> renewalSans = new();
    private string renewalSubjectDn = string.Empty;
    private List<string> renewalOriginalCdpUrls = new();
    private List<string> renewalOriginalAiaUrls = new();
    private List<string> urlChangeWarnings = new();
    // Why the selected profile can't be issued from this CA: it includes an address the CA has none of.
    private string? missingCaAddress;

    // The issuing CA's own written addresses, and the ones of them the selected profile puts into the certificate.
    // They are shown, not typed: the issuance core writes them, and they change on the CA's page.
    private CaAddressSet issuerAddresses = CaAddressSet.None;
    private List<string> derivedCdpUrls = new();
    private List<string> derivedAiaUrls = new();

    // A profile that makes a CA: where the new CA will publish. The default layout unless the operator changes it.
    private List<string> issuanceBaseUrls = new();
    private bool newCaAddressesEdited;
    private List<NewCaAddressEntry> newCaAddresses = new();

    private bool SelectedProfileMakesCa =>
        selectedProfile?.CertificateType is CertificateType.RootCa or CertificateType.IntermediateCa;

    private string NewCaName => string.IsNullOrWhiteSpace(issuanceCertName)
        ? ExtractCommonName(issuanceSubjectDn)
        : issuanceCertName.Trim();

    private List<CaAddressEntry> ProposedNewCaAddresses() =>
        NewCaName.Length == 0 ? [] : CaAddresses.Defaults(issuanceBaseUrls, NewCaName);

    private void EditNewCaAddresses()
    {
        newCaAddresses = ProposedNewCaAddresses()
            .Select(a => new NewCaAddressEntry { Kind = a.Kind, Url = a.Url }).ToList();
        newCaAddressesEdited = true;
    }

    // Impact confirmation dialog (shared by delete / revoke flows)
    private bool impactDialogHidden = true;
    private string impactDialogTitle = "Confirm";
    private string impactDialogMessage = string.Empty;
    private string impactDialogConfirmLabel = "Confirm";
    private List<ImpactItem>? impactDialogImpacts;
    private Func<Task>? impactDialogOnConfirm;
    private bool impactDialogBusy;

    // Revoke dialog
    private bool revokeDialogHidden = true;
    private List<ImpactItem>? revokeImpacts;
    private bool isRevoking;
    private RevokeReasonOption selectedRevokeReason = null!;
    private static readonly List<RevokeReasonOption> revokeReasonOptions = new()
    {
        new(0, "Unspecified"),
        new(1, "Key Compromise"),
        new(2, "CA Compromise"),
        new(3, "Affiliation Changed"),
        new(4, "Superseded"),
        new(5, "Cessation of Operation"),
        new(9, "Privilege Withdrawn"),
    };

    // Tree context menu
    private FluentMenu? contextMenu;
    private bool pendingContextMenuOpen;
    private int contextMenuX;
    private int contextMenuY;
    private CertificateChainNodeViewModel? contextMenuNode;
    private bool contextMenuOnTrustDomain;
    private bool pendingContextMenuFocus;
    private string? pendingKeyboardFocusId;
    private bool discardDialogHidden = true;
    private string? discardTargetId;

    // Re-sign dialog
    private bool resignDialogHidden = true;

    // Create CSR dialog state
    private bool csrDialogHidden = true;
    private bool isResigning;
    private DateTime? resignNotBefore = DateTime.UtcNow;
    private DateTime? resignNotAfter = DateTime.UtcNow.AddYears(5);
    private string resignPfxPassword = string.Empty;
    private DotNetObjectReference<CertificateExplorer>? dotNetRef;
    private bool pendingDragDropInit;

    protected override async Task OnInitializedAsync()
    {
        await Access.LoadAsync();
        vaultExportEnabled = (await VaultExport.GetSettingsAsync()).Enabled;
        if (vaultExportEnabled)
            vaultBackupTrustDomains = (await VaultExport.GetTrustDomainVaultSettingsAsync())
                .Where(t => t.BackupEnabled).Select(t => t.TrustDomainId).ToHashSet();
        TimeDisplay.OnChanged += StateHasChanged;

        availableKeyStorageProviders = SigningOptions.Value.AvailableProviders;

        await LoadTrustDomainListAsync();

        // An address naming a trust domain that is gone (deleted since it was bookmarked) opens with none selected.
        if (TrustDomainId > 0 && trustDomainList.All(c => c.Id != TrustDomainId))
            TrustDomainId = 0;

        if (TrustDomainId > 0)
        {
            selectedTrustDomain = trustDomainList.FirstOrDefault(c => c.Id == TrustDomainId);
            var requested = SelectedThumbprint;
            var then = ThenAction;   // read now: selecting rewrites the address without it
            await LoadTrustDomainTreeAsync(TrustDomainId);

            // Select the certificate the address names (a refresh, a bookmark or a shared link), opening its branch.
            if (!string.IsNullOrEmpty(requested) && FindNodeByThumbprint(treeNodes, requested) is { } node)
            {
                ExpandPathTo(node);
                await SelectNode(node);
                pendingHighlight = true;
                await ResumeKeyActionAsync(then);
            }
            else if (then == "delete-trust-domain" && RendererInfo.IsInteractive)
            {
                // Back from confirming: reopen the delete the operator had started.
                await DeleteTrustDomainAsync();
            }
        }
        else if (ThenAction == "add-trust-domain")
        {
            pendingAddTrustDomain = true;
        }

        shownTrustDomainId = TrustDomainId;
        addressWatched = true;
    }

    /// <summary>
    /// The address can change while the page stays open: a row in the list of trust domains is a link to one, and the
    /// menu's Trust Domains link leads back to the list. Open what the address names.
    /// </summary>
    protected override async Task OnParametersSetAsync()
    {
        if (!addressWatched || TrustDomainId == shownTrustDomainId) return;

        if (trustDomainList.FirstOrDefault(c => c.Id == TrustDomainId) is { } option)
        {
            showDropZone = false;
            await OnTrustDomainSelected(option);
            return;
        }

        // The list of trust domains, or a trust domain that is gone: none is open.
        TrustDomainId = 0;
        shownTrustDomainId = 0;
        selectedTrustDomain = null;
        trustDomainDetails = null;
        showDropZone = false;
        trustDomainListVersion++;
    }

    private async Task LoadTrustDomainListAsync()
    {
        await using var db = await DbFactory.CreateDbContextAsync();

        trustDomainList = await db.TrustDomains
            .OrderBy(c => c.Name)
            .Select(c => new TrustDomainOption
            {
                Id = c.Id,
                Name = c.Name,
                BaseUrls = c.BaseUrls.OrderBy(bu => bu.SortOrder)
                    .Select(bu => new BaseUrlViewModel { Url = bu.Url, PublishingBasePath = bu.PublishingBasePath })
                    .ToList()
            })
            .ToListAsync();
        trustDomainListVersion++;
    }

    protected override async Task OnAfterRenderAsync(bool firstRender)
    {
        if (firstRender)
        {
            dotNetRef ??= DotNetObjectReference.Create(this);
            await JS.InvokeVoidAsync("sigilInitTreeContextMenu", dotNetRef);
            await JS.InvokeVoidAsync("sigilExplorerKeys.init", dotNetRef);
            try
            {
                var tooNarrow = await JS.InvokeAsync<bool>("sigilWatchExplorerWidth", dotNetRef, SideBySideMinWidth - 1);
                if (tooNarrow != Stacked)
                {
                    stacked = tooNarrow;
                    StateHasChanged();
                }
                else
                {
                    stacked = tooNarrow;
                }
            }
            catch (JSException) { }
            catch (JSDisconnectedException) { return; }
        }

        try
        {
            await JS.InvokeVoidAsync("sigilExplorerKeys.watchTree");
        }
        catch (JSException) { }
        catch (JSDisconnectedException) { return; }

        if (pendingAddTrustDomain)
        {
            // From a link such as the Dashboard's "Create Trust Domain". The address drops the request, so a refresh
            // doesn't open the dialog again.
            pendingAddTrustDomain = false;
            if (Access.CanAdminister)
                trustDomainEditor.ShowAdd();
            Navigation.NavigateTo("/trust-domains", replace: true);
        }

        if (pendingHighlight)
        {
            pendingHighlight = false;
            await UpdateTreeHighlightsAsync();
        }

        if (pendingDragDropInit)
        {
            pendingDragDropInit = false;
            await InitDragDropAsync();
        }

        if (pendingTreeScrollTop is { } scrollTop)
        {
            pendingTreeScrollTop = null;
            await JS.InvokeVoidAsync("sigilRestoreScrollTop", TreeScrollId, scrollTop);
        }

        if (pendingScrollTracking)
        {
            pendingScrollTracking = false;
            await JS.InvokeVoidAsync("sigilExplorerState.trackScroll", TreeScrollId, loadedTreeTrustDomainId);
        }

        if (pendingKeyboardFocusId is { } focusId)
        {
            pendingKeyboardFocusId = null;
            try { await JS.InvokeVoidAsync("sigilExplorerKeys.focusTreeItem", focusId); }
            catch (JSException) { }
            catch (JSDisconnectedException) { return; }
        }

        // The menu opens after the render that moved its anchor to the pointer or the tree item.
        if (pendingContextMenuOpen)
        {
            pendingContextMenuOpen = false;
            try
            {
                if (contextMenu != null)
                    await contextMenu.OpenMenuAsync(TrustDomainTree.ContextAnchorId);
            }
            catch (JSException) { }
            catch (JSDisconnectedException) { return; }
        }

        if (pendingContextMenuFocus)
        {
            pendingContextMenuFocus = false;
            try { await JS.InvokeVoidAsync("sigilExplorerKeys.focusMenu", TrustDomainTree.ContextMenuId); }
            catch (JSException) { }
            catch (JSDisconnectedException) { }
        }
    }

    [JSInvokable]
    public async Task OnTreeContextMenuAsync(string elementId, int x, int y, bool fromKeyboard = false)
    {
        if (elementId.StartsWith(TrustDomainNodeIdPrefix, StringComparison.Ordinal))
        {
            if (trustDomainDetails == null || elementId != TrustDomainNodeId) return;
            contextMenuNode = null;
            contextMenuOnTrustDomain = true;
            contextMenuX = x;
            contextMenuY = y;
            await SelectTrustDomainNodeAsync();
            pendingContextMenuOpen = true;
            if (fromKeyboard) pendingContextMenuFocus = true;
            StateHasChanged();
            return;
        }

        CertificateChainNodeViewModel? node = null;
        if (elementId.StartsWith("tree-crl-", StringComparison.Ordinal))
        {
            if (int.TryParse(elementId["tree-crl-".Length..], out var crlId))
                node = FindNodeById(treeNodes, crlId, "Crl");
        }
        else if (elementId.StartsWith("tree-", StringComparison.Ordinal))
        {
            var thumbprint = elementId["tree-".Length..];
            node = FindNodeByThumbprint(treeNodes, thumbprint);
        }
        if (node == null) return;

        // Load the node first so selectedNodeCanSign / selectedNodeHasPrivateKey are correct
        // by the time the menu paints — otherwise CA-only items (Regen CRL, Publish AIA…)
        // are hidden because they're gated on stale selection state from the previous click.
        contextMenuOnTrustDomain = false;
        contextMenuNode = node;
        contextMenuX = x;
        contextMenuY = y;
        await SelectNode(node);
        pendingContextMenuOpen = true;
        if (fromKeyboard) pendingContextMenuFocus = true;
        StateHasChanged();
    }

    [JSInvokable]
    public async Task OnTreeKeyboardActivate(string elementId, bool expand)
    {
        if (expand)
            await SetKeyboardExpandedAsync(elementId, true);
        if (!TrustDomainTree.TryParse(elementId, out var parsed))
            return;

        if (parsed.Kind == TreeNodeKind.TrustDomain)
        {
            if (elementId == TrustDomainNodeId)
                await SelectTrustDomainNodeAsync();
        }
        else if (FindNodeByElementId(elementId) is { } node)
        {
            await SelectNode(node);
        }

        pendingKeyboardFocusId = elementId;
    }

    /// <summary>
    /// A click on a tree row. The tree itself reports a change of row; a click on the row it already holds says
    /// nothing, and that is the way back to a CA from one of its certificates or CRLs.
    /// </summary>
    [JSInvokable]
    public async Task OnTreeRowClicked(string elementId)
    {
        if (selectedNode == null || IsCaNode(selectedNode))
            return;
        if (FindNodeByElementId(elementId) is { } node && IsCaNode(node))
        {
            await SelectNode(node);
            StateHasChanged();
        }
    }

    // Narrower than this and the tree and the details no longer fit side by side: the tree goes on top.
    private const int SideBySideMinWidth = 1100;
    private bool? stacked;

    /// <summary>Until the browser has said how wide it is, a phone-width screen is the only one known to be narrow.</summary>
    private bool Stacked => stacked ?? NarrowScreen;

    /// <summary>The window was made narrower or wider across the width where the layout changes.</summary>
    [JSInvokable]
    public async Task OnExplorerWidthChanged(bool tooNarrow)
    {
        if (stacked == tooNarrow)
            return;
        stacked = tooNarrow;
        StateHasChanged();
        // The tree is drawn again in its new place: mark the current row on it once it is there.
        await Task.Yield();
        await UpdateTreeHighlightsAsync();
    }

    [JSInvokable]
    public Task OnTreeKeyboardExpanded(string elementId, bool expanded) =>
        SetKeyboardExpandedAsync(elementId, expanded);

    [JSInvokable]
    public void PromptDiscard(string dialogId)
    {
        if (!TrustDomainDialogs.IsEntry(dialogId))
            return;
        discardTargetId = dialogId;
        discardDialogHidden = false;
        StateHasChanged();
    }

    private async Task DiscardChangesAsync()
    {
        var id = discardTargetId;
        discardTargetId = null;
        discardDialogHidden = true;
        if (!string.IsNullOrEmpty(id))
        {
            try { await JS.InvokeVoidAsync("sigilExplorerKeys.clickDismiss", id); }
            catch (JSException) { }
            catch (JSDisconnectedException) { }
        }
    }

    private async Task SetKeyboardExpandedAsync(string elementId, bool expanded)
    {
        if (!TrustDomainTree.TryParse(elementId, out var parsed))
            return;

        if (parsed.Kind == TreeNodeKind.TrustDomain)
        {
            if (elementId != TrustDomainNodeId)
                return;
            await OnNodeExpandedChangedAsync(TrustDomainNodeKey(TrustDomainId), expanded);
            pendingKeyboardFocusId = elementId;
            return;
        }

        var node = FindNodeByElementId(elementId);
        if (node == null || node.Children.Count == 0)
            return;
        await OnNodeExpandedChangedAsync(node, expanded);
        pendingKeyboardFocusId = elementId;
    }

    private CertificateChainNodeViewModel? FindNodeByElementId(string elementId)
    {
        if (!TrustDomainTree.TryParse(elementId, out var parsed))
            return null;
        return parsed.Kind switch
        {
            TreeNodeKind.Crl => FindNodeById(treeNodes, parsed.Id, "Crl"),
            TreeNodeKind.Certificate => FindNodeByThumbprint(treeNodes, parsed.Thumbprint),
            _ => null,
        };
    }

    private async Task InitDragDropAsync()
    {
        dotNetRef ??= DotNetObjectReference.Create(this);

        var dragItems = new List<object>();
        var dropTargets = new List<object>();

        CollectDragDropNodes(treeNodes, dragItems, dropTargets);

        if (dragItems.Count > 0)
        {
            await JS.InvokeVoidAsync("sigilInitDragDrop", dotNetRef, dragItems, dropTargets);
        }
    }

    private static void CollectDragDropNodes(
        List<CertificateChainNodeViewModel> nodes,
        List<object> dragItems,
        List<object> dropTargets)
    {
        foreach (var node in nodes)
        {
            if (node.EntityType == "IssuedCertificate" && node.Status == CertificateStatus.Stale)
            {
                dragItems.Add(new { thumbprint = node.Thumbprint, id = node.Id, entityType = node.EntityType });
            }

            if (node.EntityType == "CaCertificate" && node.KeyStorage != null && !node.IsSuperseded)
            {
                dropTargets.Add(new { thumbprint = node.Thumbprint, id = node.Id, name = node.Name });
            }

            CollectDragDropNodes(node.Children, dragItems, dropTargets);
        }
    }

    [JSInvokable]
    public async Task OnDragDropRenew(int certId, string entityType, int targetCaId, string targetCaName)
    {
        var node = FindNodeById(treeNodes, certId, entityType);
        if (node == null) return;

        await SelectNode(node);

        renewalOriginalCdpUrls = ExtractExtensionUrls(selectedCert, "2.5.29.31");
        renewalOriginalAiaUrls = ExtractExtensionUrls(selectedCert, "1.3.6.1.5.5.7.1.1");
        urlChangeWarnings.Clear();

        renewalSubjectDn = selectedCert?.Subject ?? string.Empty;
        renewalSans.Clear();
        foreach (var san in subjectAltNames)
        {
            var trimmed = san.Trim();
            if (TryParseSan(trimmed, "URL=", SanType.Uri, out var entry) ||
                TryParseSan(trimmed, "URI:", SanType.Uri, out entry) ||
                TryParseSan(trimmed, "Uri:", SanType.Uri, out entry) ||
                TryParseSan(trimmed, "DNS Name=", SanType.Dns, out entry) ||
                TryParseSan(trimmed, "DNS:", SanType.Dns, out entry) ||
                TryParseSan(trimmed, "Dns:", SanType.Dns, out entry) ||
                TryParseSan(trimmed, "RFC822 Name=", SanType.Email, out entry) ||
                TryParseSan(trimmed, "email:", SanType.Email, out entry) ||
                TryParseSan(trimmed, "Email:", SanType.Email, out entry) ||
                TryParseSan(trimmed, "IP Address=", SanType.IpAddress, out entry) ||
                TryParseSan(trimmed, "IP:", SanType.IpAddress, out entry) ||
                TryParseSan(trimmed, "IpAddress:", SanType.IpAddress, out entry) ||
                TryParseSan(trimmed, "Npi:", SanType.Npi, out entry))
            {
                renewalSans.Add(entry);
            }
        }

        isRenewMode = true;
        await ShowIssuanceDialog(targetCaId, targetCaName);
        KeepKeyStorageOf(node);
        isRenewMode = true;
        renewalSeedPending = true;

        // Match profile from original cert
        await using var db = await DbFactory.CreateDbContextAsync();
        var issued = await db.IssuedCertificates.FindAsync(certId);
        if (issued?.ProfileId != null)
        {
            var match = availableProfiles.FirstOrDefault(t => t.Id == issued.ProfileId);
            if (match != null)
            {
                selectedProfile = match;
                OnProfileSelected(match);
            }
        }

        if (selectedProfile == null || selectedProfile.CertificateType != CertificateType.EndEntityClient)
        {
            var match = availableProfiles.FirstOrDefault(t => t.CertificateType == CertificateType.EndEntityClient)
                        ?? availableProfiles.FirstOrDefault();
            if (match != null) selectedProfile = match;
        }

        RestrictToRenewalProfiles(selectedCert);
        OnProfileSelected(selectedProfile);
        if (selectedProfile != null)
            await EnsureProfileSanListsLoadedAsync(selectedProfile);
        issuanceCertName = node.Name + " (renewed)";
        StateHasChanged();
    }

    private static CertificateChainNodeViewModel? FindNodeById(
        List<CertificateChainNodeViewModel> nodes, int id, string entityType)
    {
        foreach (var node in nodes)
        {
            if (node.Id == id && node.EntityType == entityType) return node;
            var found = FindNodeById(node.Children, id, entityType);
            if (found != null) return found;
        }
        return null;
    }

    private async Task OnTrustDomainSelected(TrustDomainOption? option)
    {
        if (option != null)
        {
            selectedTrustDomain = option;
            TrustDomainId = option.Id;
            shownTrustDomainId = option.Id;

            // Keep the trust domain in the address so a refresh (or a copied link) reopens it.
            // Replace, not push: switching domains shouldn't pile up Back-button entries.
            Navigation.NavigateTo($"/trust-domains/{option.Id}", replace: true);

            await LoadTrustDomainTreeAsync(option.Id);
        }
    }

    private async Task LoadTrustDomainTreeAsync(int trustDomainId)
    {
        // Rebuilding the tree scrolls it to the top: after a delete or other change, put it back where it was.
        var reloading = trustDomainId == loadedTreeTrustDomainId && treeNodes.Count > 0;
        double? scrollTop = reloading
            ? await JS.InvokeAsync<double>("sigilGetScrollTop", TreeScrollId)
            : null;

        // A reload keeps the selected certificate selected, if it's still there.
        var reselect = reloading && selectedNode != null ? NodeKey(selectedNode) : null;

        // Opening a trust domain: restore how this browser last left its tree. The browser's storage can't be read
        // while prerendering; the interactive render that follows does it.
        if (!reloading && RendererInfo.IsInteractive)
        {
            var saved = await ReadExplorerStateAsync(trustDomainId);
            collapsedNodes = saved?.Tree?.Collapsed?.ToHashSet() ?? new();
            scrollTop = saved?.Tree?.ScrollTop;
            if (!treeFilterRestored && saved?.Filter is { } filter)
            {
                treeFilterExpanded = filter.Open;
                treeFilterText = filter.Text ?? string.Empty;
                selectedTreeStatusFilter = treeStatusFilterOptions.FirstOrDefault(o => o.Label == filter.Status)
                    ?? treeStatusFilterOptions[0];
            }
            treeFilterRestored = true;
        }

        isLoadingTree = true;
        StateHasChanged();

        var treeData = await ManagementService.GetTrustDomainTreeAsync(trustDomainId);
        trustDomainDetails = await TrustDomainService.GetAsync(trustDomainId);

        selectedTrustDomainName = treeData.TrustDomainName;
        trustDomainValidations = treeData.Validations;
        treeNodes = treeData.TreeNodes;
        RecomputeVisibleNodes();

        // Background check: validate Vault Transit-signed nodes' keys still exist
        _ = CheckRemoteKeysAsync(treeNodes);

        treeVersion++;
        loadedTreeTrustDomainId = trustDomainId;
        pendingTreeScrollTop = scrollTop;
        selectedTreeItem = null;
        selectedNode = null;
        selectedCert?.Dispose();
        selectedCert = null;
        selectedCrl = null;
        chainValidation = null;
        tefcaResults = null;
        asn1Root = null;
        subjectAltNames.Clear();
        isLoadingTree = false;
        pendingDragDropInit = true;
        pendingScrollTracking = true;

        if (reselect != null && FindNodeByKey(treeNodes, reselect) is { } stillThere)
        {
            await SelectNode(stillThere);
        }
        else
        {
            // With no certificate selected the trust domain is: the details panel shows its settings.
            SelectTrustDomainNode();
        }
        pendingHighlight = true;

        await RefreshPendingVaultUpdatesAsync(trustDomainId, prompt: true);
    }

    // --- Remembered tree state ---

    private sealed record SavedTree(List<string>? Collapsed, double? ScrollTop);
    private sealed record SavedFilter(bool Open, string? Text, string? Status);
    private sealed record SavedExplorerState(SavedTree? Tree, SavedFilter? Filter);

    private async Task<SavedExplorerState?> ReadExplorerStateAsync(int trustDomainId)
    {
        try
        {
            return await JS.InvokeAsync<SavedExplorerState?>("sigilExplorerState.read", trustDomainId);
        }
        catch (JSException)
        {
            return null;
        }
    }

    private static string NodeKey(CertificateChainNodeViewModel node) => $"{node.EntityType}:{node.Id}";

    /// <summary>A filter opens every branch, so no match hides inside a collapsed CA.</summary>
    private bool IsExpanded(CertificateChainNodeViewModel node) => IsExpanded(NodeKey(node));

    private bool IsExpanded(string nodeKey) => IsTreeFilterActive || !collapsedNodes.Contains(nodeKey);

    private Task OnNodeExpandedChangedAsync(CertificateChainNodeViewModel node, bool expanded) =>
        OnNodeExpandedChangedAsync(NodeKey(node), expanded);

    private async Task OnNodeExpandedChangedAsync(string nodeKey, bool expanded)
    {
        var changed = expanded ? collapsedNodes.Remove(nodeKey) : collapsedNodes.Add(nodeKey);
        if (changed)
            await JS.InvokeVoidAsync("sigilExplorerState.writeCollapsed", loadedTreeTrustDomainId, collapsedNodes);
    }

    /// <summary>Opens every collapsed CA above <paramref name="node"/>, so it can be seen once selected.</summary>
    private void ExpandPathTo(CertificateChainNodeViewModel node)
    {
        var path = new List<CertificateChainNodeViewModel>();
        if (!FindPath(treeNodes, node, path)) return;
        var opened = collapsedNodes.Remove(TrustDomainNodeKey(loadedTreeTrustDomainId));
        foreach (var ancestor in path.Take(path.Count - 1))
            opened |= collapsedNodes.Remove(NodeKey(ancestor));
        if (opened)
            treeVersion++;
    }

    private static bool FindPath(List<CertificateChainNodeViewModel> nodes, CertificateChainNodeViewModel target,
        List<CertificateChainNodeViewModel> path)
    {
        foreach (var node in nodes)
        {
            path.Add(node);
            if (node == target || FindPath(node.Children, target, path)) return true;
            path.RemoveAt(path.Count - 1);
        }
        return false;
    }

    private static CertificateChainNodeViewModel? FindNodeByKey(List<CertificateChainNodeViewModel> nodes, string key)
    {
        foreach (var node in nodes)
        {
            if (NodeKey(node) == key) return node;
            if (FindNodeByKey(node.Children, key) is { } found) return found;
        }
        return null;
    }

    /// <summary>
    /// Keeps the selected certificate in the address (<c>?thumbprint=</c>), so a refresh, the Back button or a copied
    /// link reopens it. Replaces the entry rather than adding one per click.
    /// </summary>
    private void KeepSelectionInAddress()
    {
        if (!RendererInfo.IsInteractive || TrustDomainId <= 0) return;
        var target = selectedNode is { EntityType: not "Crl", Thumbprint: { Length: > 0 } thumbprint }
            ? $"trust-domains/{TrustDomainId}?thumbprint={Uri.EscapeDataString(thumbprint)}"
            : $"trust-domains/{TrustDomainId}";
        if (!string.Equals(Navigation.ToBaseRelativePath(Navigation.Uri), target, StringComparison.OrdinalIgnoreCase))
            Navigation.NavigateTo("/" + target, replace: true);
    }

    private async Task SaveTreeFilterAsync()
    {
        if (RendererInfo.IsInteractive)
            await JS.InvokeVoidAsync("sigilExplorerState.writeFilter",
                new SavedFilter(treeFilterExpanded, treeFilterText, selectedTreeStatusFilter.Label));
    }

    private async Task ToggleTreeFilterAsync()
    {
        treeFilterExpanded = !treeFilterExpanded;
        await SaveTreeFilterAsync();
    }


    // --- Tree selection ---

    private async Task OnTreeItemSelected(FluentTreeItem? item)
    {
        selectedTreeItem = item;
        isRenaming = false;

        if (item?.Data is CertificateChainNodeViewModel node)
        {
            await SelectNode(node);
        }
        else if (item?.Data is TrustDomainViewModel)
        {
            await SelectTrustDomainNodeAsync();
        }
    }

    /// <summary>Makes the trust domain, the tree's top node, what the details panel shows.</summary>
    private void SelectTrustDomainNode()
    {
        trustDomainSelected = true;
        isRenaming = false;
        selectedNode = null;
        selectedCert?.Dispose();
        selectedCert = null;
        selectedCrl = null;
        chainValidation = null;
        tefcaResults = null;
        asn1Root = null;
        subjectAltNames.Clear();
        CloseIssuerDetails();
        KeepSelectionInAddress();
    }

    private async Task SelectTrustDomainNodeAsync()
    {
        SelectTrustDomainNode();
        await UpdateTreeHighlightsAsync();
    }

    private async Task SelectNode(CertificateChainNodeViewModel node)
    {
        trustDomainSelected = false;
        // The search and status choice belong to one CA's table: they stay while its certificates are looked at
        // and start afresh under another CA.
        if (IsCaNode(node) && node.Id != issuedForCaId)
        {
            issuedForCaId = node.Id;
            issuedSearch = string.Empty;
            issuedStatus = "all";
        }
        selectedNode = node;
        KeepSelectionInAddress();
        selectedCert?.Dispose();
        selectedCert = null;
        selectedCrl = null;
        selectedNodeHasPrivateKey = false;
        selectedNodeHasRemoteKey = false;
        selectedNodeAutoRenew = true;
        selectedNodeBackupExcluded = false;
        selectedNodeVersion = 1;
        selectedNodeRenewalOfName = null;
        selectedNodeProfileName = null;
        selectedNodeOrigin = null;
        chainValidation = null;
        tefcaResults = null;
        selectedFollowsTefca = false;
        asn1Root = null;
        subjectAltNames.Clear();
        CloseIssuerDetails();

        // CRL selection still uses DbFactory (CRL detail view is UI-specific)
        if (node.EntityType == "Crl")
        {
            await using var db = await DbFactory.CreateDbContextAsync();
            var crl = await db.Crls
                .Include(c => c.CaCertificate)
                .Include(c => c.Revocations)
                .FirstOrDefaultAsync(c => c.Id == node.Id);

            if (crl != null)
            {
                selectedCrl = new CrlViewModel
                {
                    Id = crl.Id,
                    CaCertificateId = crl.CaCertificateId,
                    CaName = crl.CaCertificate.Name,
                    CrlNumber = crl.CrlNumber,
                    ThisUpdate = crl.ThisUpdate,
                    NextUpdate = crl.NextUpdate,
                    SignatureAlgorithm = crl.SignatureAlgorithm,
                    SignatureValid = crl.SignatureValid,
                    FileName = crl.FileName,
                    Thumbprint = Convert.ToHexString(System.Security.Cryptography.SHA1.HashData(crl.RawBytes)),
                    AuthorityKeyIdentifier = ExtractCrlAki(crl.RawBytes),
                    RevokedCount = crl.Revocations.Count,
                    ImportedAt = crl.ImportedAt,
                    RevokedCertificates = crl.Revocations
                        .OrderBy(r => r.RevocationDate)
                        .Select(r => new RevokedCertEntry
                        {
                            SerialNumber = r.RevokedCertSerialNumber,
                            Thumbprint = r.RevokedCertThumbprint,
                            RevocationDate = r.RevocationDate,
                            ReasonCode = r.RevocationReason
                        })
                        .ToList()
                };

                asn1Root = Asn1Parser.Parse(crl.RawBytes);
            }

            await UpdateTreeHighlightsAsync();
            return;
        }

        var details = await ManagementService.GetNodeDetailsAsync(node.Id, node.EntityType);
        selectedNodeHasPrivateKey = details.HasPrivateKey;
        selectedNodeHasRemoteKey = details.HasRemoteKey;
        selectedNodeAutoRenew = details.AutoRenew;
        if (CanBackUpToVault)
            selectedNodeBackupExcluded = await VaultExport.IsBackupExcludedAsync(node.EntityType, node.Id);
        selectedNodeVersion = details.Version;
        selectedNodeRenewalOfName = details.RenewalOfName;
        selectedNodeProfileName = details.ProfileName;
        selectedNodeOrigin = node.EntityType == "IssuedCertificate" ? await CertificateSearch.OriginAsync(node.Id) : null;
        selectedFollowsTefca = node.EntityType == "IssuedCertificate" && await TefcaConformance.IsFollowedForAsync(node.Id);

        if (!string.IsNullOrEmpty(details.Pem))
        {
            try
            {
                selectedCert = X509Certificate2.CreateFromPem(details.Pem);
                asn1Root = Asn1Parser.ParsePem(details.Pem);

                if (!string.IsNullOrEmpty(node.Thumbprint)
                    && trustDomainValidations.TryGetValue(node.Thumbprint, out var cached))
                {
                    chainValidation = cached;
                }
                else
                {
                    if (node.EntityType == "CaCertificate")
                        chainValidation = await ChainValidator.ValidateCaCertificateAsync(node.Id);
                    else
                        chainValidation = await ChainValidator.ValidateIssuedCertificateAsync(node.Id);
                }
            }
            catch { }
        }

        // The certificate is the record of its own names. The stored text is only used without it: a row imported
        // on Linux before names were decoded holds every name in one entry ("DNS:a, DNS:b").
        if (selectedCert?.Extensions["2.5.29.17"] is { } sanExt)
        {
            subjectAltNames = SubjectAltNameText.Describe(sanExt);
        }
        else if (!string.IsNullOrEmpty(details.SubjectAltNames))
        {
            subjectAltNames = details.SubjectAltNames.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToList();
        }

        await UpdateTreeHighlightsAsync();
    }

    private async Task CopySubjectDnAsync()
    {
        var dn = contextMenuNode?.Subject ?? contextMenuNode?.Name;
        if (string.IsNullOrEmpty(dn)) return;
        await JS.InvokeVoidAsync("sigilCopyText", dn);
        ToastService.ShowSuccess("Subject DN copied to clipboard");
    }

    private async Task DownloadCrlAsync()
    {
        if (contextMenuNode?.EntityType != "Crl") return;
        await JS.InvokeVoidAsync("open", $"/api/crl/{contextMenuNode.Id}/download", "_blank");
    }

    private async Task RepublishCrlAsync()
    {
        if (selectedCrl == null) return;
        try
        {
            await CrlGenService.PublishCrlAsync(selectedCrl.CaCertificateId);
            ToastService.ShowSuccess($"Re-published CRL #{selectedCrl.CrlNumber} to configured CDP URLs.");
        }
        catch (Exception ex)
        {
            ToastService.ShowCopyableError($"Re-publish failed: {ex.Message}");
        }
    }

    private async Task RevalidateSelectedAsync()
    {
        if (selectedNode == null || selectedNode.EntityType == "Crl") return;

        isRevalidating = true;
        StateHasChanged();

        try
        {
            // Full validation with online CRL resolution
            if (selectedNode.EntityType == "CaCertificate")
                chainValidation = await ChainValidator.ValidateCaCertificateAsync(selectedNode.Id);
            else
                chainValidation = await ChainValidator.ValidateIssuedCertificateAsync(selectedNode.Id);

            if (!string.IsNullOrEmpty(selectedNode.Thumbprint) && chainValidation != null)
            {
                trustDomainValidations[selectedNode.Thumbprint] = chainValidation;
                selectedNode.Status = CertificateManagementService.DeriveStatus(
                    selectedNode.Thumbprint, selectedNode.NotAfter, false, trustDomainValidations);
            }
        }
        catch (Exception ex)
        {
            ToastService.ShowCopyableError($"Validation failed: {ex.Message}");
        }
        finally
        {
            isRevalidating = false;
            StateHasChanged();
        }
    }

    /// <summary>True when the selected CA node already has a non-archived CRL.</summary>
    private bool SelectedCaHasCrl =>
        selectedNode?.EntityType == "CaCertificate"
        && selectedNode.LatestCrlFreshness != CrlFreshness.Missing;

    /// <summary>
    /// The latest (highest CRL number, non-archived) CRL node under the selected CA, if any.
    /// Drives the "Download CRL" action on the CA detail panel.
    /// </summary>
    private CertificateChainNodeViewModel? GetLatestCrlNode() =>
        selectedNode?.EntityType == "CaCertificate"
            ? selectedNode.Children.FirstOrDefault(c => c.EntityType == "Crl" && c.IsLatestCrl)
            : null;

    /// <summary>
    /// Reloads the tree and re-selects the node with the given thumbprint so the detail
    /// panel stays on the certificate the operator was working with.
    /// </summary>
    private async Task ReloadTreeAndReselectAsync(string? thumbprint)
    {
        await LoadTrustDomainTreeAsync(TrustDomainId);
        if (string.IsNullOrEmpty(thumbprint)) return;

        var node = FindNodeByThumbprint(treeNodes, thumbprint);
        if (node != null)
            await SelectNode(node);
    }

    private async Task GenerateCrlForSelectedAsync()
    {
        if (isGeneratingCrl || selectedNode == null) return;
        if (selectedNode.CertificateRole is not ("RootCA" or "IntermediateCA")) return;

        isGeneratingCrl = true;
        StateHasChanged();

        try
        {
            var caThumbprint = selectedNode.Thumbprint;
            var result = await CrlGenService.GenerateCrlAsync(selectedNode.Id);
            if (result.IsSuccess)
            {
                ToastService.ShowSuccess($"CRL #{result.CrlNumber} generated ({result.RevokedCount} revoked certs). Use Download CRL to save it.");
                await ReloadTreeAndReselectAsync(caThumbprint);
            }
            else
            {
                ToastService.ShowCopyableError($"CRL generation failed: {result.Error}");
            }
        }
        catch (Exception ex)
        {
            ToastService.ShowCopyableError($"CRL generation failed: {ex.Message}");
        }
        finally
        {
            isGeneratingCrl = false;
            StateHasChanged();
        }
    }

    private async Task ShowPublishCrlDialog()
    {
        if (selectedNode == null) return;

        await using var db = await DbFactory.CreateDbContextAsync();
        var ca = await db.CaCertificates.FindAsync(selectedNode.Id);
        var trustDomain = ca != null ? await db.TrustDomains.FindAsync(ca.TrustDomainId) : null;
        var days = trustDomain?.CrlValidityDays ?? 0;
        if (days <= 0) days = 7;

        crlOverrideNextUpdate = DateTime.UtcNow.AddDays(days);
        crlOverrideDialogHidden = false;
    }

    private async Task GenerateCrlWithOverrideAsync()
    {
        if (selectedNode == null || crlOverrideNextUpdate == null) return;

        crlOverrideDialogHidden = true;
        var validity = crlOverrideNextUpdate.Value - DateTime.UtcNow;
        if (validity <= TimeSpan.Zero)
        {
            ToastService.ShowCopyableError("NextUpdate must be in the future.");
            return;
        }

        isGeneratingCrl = true;
        StateHasChanged();

        try
        {
            var caThumbprint = selectedNode.Thumbprint;
            var result = await CrlGenService.GenerateCrlAsync(selectedNode.Id, validity);
            if (result.IsSuccess)
            {
                ToastService.ShowSuccess($"CRL #{result.CrlNumber} generated (next update: {TimeDisplay.FormatMedium(result.NextUpdate)} {TimeDisplay.Label}). Use Download CRL to save it.");
                await ReloadTreeAndReselectAsync(caThumbprint);
            }
            else
            {
                ToastService.ShowCopyableError($"CRL generation failed: {result.Error}");
            }
        }
        catch (Exception ex)
        {
            ToastService.ShowCopyableError($"CRL generation failed: {ex.Message}");
        }
        finally
        {
            isGeneratingCrl = false;
            StateHasChanged();
        }
    }

    private async Task PublishAiaForSelectedAsync()
    {
        if (isPublishingAia || selectedNode == null) return;
        if (selectedNode.CertificateRole is not ("RootCA" or "IntermediateCA")) return;

        isPublishingAia = true;
        StateHasChanged();

        try
        {
            var result = await PublishingService.PublishAiaCertificateAsync(selectedNode.Id);
            if (result.Success)
                ToastService.ShowSuccess($"Published certificate to {result.PublishedCount} endpoint(s)");
            else if (result.Error?.Contains("publishing paths") == true)
                ToastService.ShowWarning(result.Error);
            else
                ToastService.ShowCopyableError(result.Error ?? "AIA publish failed.");
        }
        catch (Exception ex)
        {
            ToastService.ShowCopyableError($"AIA publish failed: {ex.Message}");
        }
        finally
        {
            isPublishingAia = false;
            StateHasChanged();
        }
    }

    private async Task EnsureIssuerPublishedAsync(int issuingCaId)
    {
        try
        {
            await PublishingService.EnsureIssuerPublishedAsync(issuingCaId);
        }
        catch
        {
        }
    }

    private async Task ValidateOnlineAsync()
    {
        if (selectedNode == null || selectedNode.EntityType == "Crl") return;

        isValidatingOnline = true;
        StateHasChanged();

        try
        {
            if (selectedNode.EntityType == "CaCertificate")
                chainValidation = await ChainValidator.ValidateCaCertificateOnlineAsync(selectedNode.Id);
            else
                chainValidation = await ChainValidator.ValidateIssuedCertificateOnlineAsync(selectedNode.Id);

            if (!string.IsNullOrEmpty(selectedNode.Thumbprint) && chainValidation != null)
            {
                trustDomainValidations[selectedNode.Thumbprint] = chainValidation;
                selectedNode.Status = CertificateManagementService.DeriveStatus(
                    selectedNode.Thumbprint, selectedNode.NotAfter, false, trustDomainValidations);
            }
        }
        catch (Exception ex)
        {
            ToastService.ShowCopyableError($"Online validation failed: {ex.Message}");
        }
        finally
        {
            isValidatingOnline = false;
            StateHasChanged();
        }
    }

    // --- Rename Methods ---

    private void StartRename()
    {
        if (selectedNode == null) return;
        renamingValue = selectedNode.Name;
        isRenaming = true;
    }

    private void CancelRename()
    {
        isRenaming = false;
    }

    private async Task OnRenameKeyDown(Microsoft.AspNetCore.Components.Web.KeyboardEventArgs e)
    {
        if (e.Key == "Enter") await SaveRenameAsync();
        else if (e.Key == "Escape") CancelRename();
    }

    private async Task SaveRenameAsync()
    {
        if (selectedNode == null || string.IsNullOrWhiteSpace(renamingValue)) return;

        var trimmed = renamingValue.Trim();
        if (trimmed == selectedNode.Name)
        {
            isRenaming = false;
            return;
        }

        var result = await ManagementService.RenameAsync(selectedNode.Id, selectedNode.EntityType, trimmed);
        if (result.Success)
            selectedNode.Name = trimmed;

        isRenaming = false;
        StateHasChanged();
    }

    private string GetCerDownloadUrl()
    {
        if (selectedNode == null) return "#";
        return selectedNode.EntityType == "CaCertificate"
            ? $"/api/ca/{selectedNode.Id}/download/cer"
            : $"/api/issued/{selectedNode.Id}/download/cer";
    }

    private string GetPfxDownloadUrl()
    {
        if (selectedNode == null) return "#";
        return selectedNode.EntityType == "CaCertificate"
            ? $"/api/ca/{selectedNode.Id}/download/p12"
            : $"/api/issued/{selectedNode.Id}/download/p12";
    }

    private Task DownloadAsync(string url) => JS.InvokeVoidAsync("sigilDownloadFile", url).AsTask();

    // --- Export to Vault ---

    private bool vaultExportEnabled;
    private Shared.VaultExportDialog vaultExportDialog = null!;

    /// <summary>Public files (.cer, .crl) go to Vault for operators and key custodians; .p12 needs KeyCustodian.</summary>
    private bool CanExportToVault => Access.CanOperate || Access.CanExportKeys;

    private string VaultExportTitle => CanExportToVault
        ? "Write it to the trust domain's Vault namespace"
        : "Exporting to Vault requires the CaOperator or KeyCustodian role.";

    private async Task ExportSelectedToVaultAsync(VaultExportArtifact artifact)
    {
        if (selectedNode == null) return;
        if (artifact is VaultExportArtifact.P12 or VaultExportArtifact.P12WithChain
            && !await KeyConfirmation.EnsureAsync(ReturnHere(null)))
            return;
        await ExportToVaultAsync(selectedNode.EntityType, selectedNode.Id, artifact, selectedNode.Name);
    }

    private Task ExportToVaultAsync(string entityType, int id, VaultExportArtifact artifact, string name) =>
        vaultExportDialog.ShowAsync(new VaultExportTarget(entityType, id, artifact), name);

    private HashSet<int> vaultBackupTrustDomains = new();
    private Shared.VaultBackupDialog vaultBackupDialog = null!;
    private Shared.TreeExportDialog treeExportDialog = null!;
    private Shared.VaultUpdateDialog vaultUpdateDialog = null!;
    private IReadOnlyList<VaultPendingUpdate> pendingVaultUpdates = [];
    private int pendingVaultTrustDomainId;

    /// <summary>
    /// Rechecks which certificates changed since they went to Vault. When <paramref name="prompt"/> and the count
    /// grew while the operator stayed on this trust domain, they just renewed or rekeyed one here: ask for the
    /// Vault token now rather than leave it to the banner.
    /// </summary>
    private async Task RefreshPendingVaultUpdatesAsync(int trustDomainId, bool prompt)
    {
        int? before = pendingVaultTrustDomainId == trustDomainId ? pendingVaultUpdates.Count : null;
        pendingVaultUpdates = CanBackUpToVault ? await VaultExport.GetPendingUpdatesAsync(trustDomainId) : [];
        pendingVaultTrustDomainId = trustDomainId;

        if (prompt && before is int count && pendingVaultUpdates.Count > count && CanExportToVault)
            await vaultUpdateDialog.ShowAsync(trustDomainId);
    }

    /// <summary>An Admin turned on full backup for the selected trust domain in Settings.</summary>
    private bool CanBackUpToVault => vaultExportEnabled && vaultBackupTrustDomains.Contains(TrustDomainId);

    private string VaultBackupTitle => CanExportToVault
        ? "Write every certificate and CRL of this trust domain (and, for a KeyCustodian, its .p12 files) to Vault"
        : "Backing up to Vault requires the CaOperator or KeyCustodian role.";

    // --- .p12 download dialog ---

    private bool p12DialogHidden = true;
    private bool p12IncludeChain;
    private string? p12Password;
    private string? p12PasswordAgain;
    private bool p12ShowPassword;

    private bool P12PasswordsDiffer =>
        !string.Equals(p12Password ?? string.Empty, p12PasswordAgain ?? string.Empty, StringComparison.Ordinal);

    /// <summary>
    /// This page with the selected certificate, to come back to after confirming; <paramref name="then"/> reopens the
    /// action the operator had started.
    /// </summary>
    private string ReturnHere(string? then)
    {
        var trustDomainId = TrustDomainId > 0 ? TrustDomainId : selectedTrustDomain?.Id ?? 0;
        var url = trustDomainId > 0 ? $"/trust-domains/{trustDomainId}" : "/trust-domains";
        if (selectedNode != null && trustDomainId > 0)
            url += $"?thumbprint={Uri.EscapeDataString(selectedNode.Thumbprint)}" + (then != null ? $"&then={then}" : "");
        return url;
    }

    /// <summary>
    /// Back from confirming: reopen what the operator had started. Selecting the certificate has already rewritten the
    /// address without <c>then</c>, so a refresh doesn't reopen it. Not while prerendering, only on the live page.
    /// </summary>
    private async Task ResumeKeyActionAsync(string? then)
    {
        if (then == null || selectedNode == null || !RendererInfo.IsInteractive) return;
        if (then == "p12" && selectedNodeHasPrivateKey)
            await ShowP12DownloadDialog();
        else if (then == "delete")
            await DeleteSelectedAsync();
    }

    private bool SelectedNodeHoldsAKey =>
        selectedNodeHasPrivateKey || !string.IsNullOrEmpty(selectedNode?.KeyStorage);

    private async Task ShowP12DownloadDialog()
    {
        if (selectedNode == null) return;
        if (!await KeyConfirmation.EnsureAsync(ReturnHere("p12"))) return;
        p12IncludeChain = false;
        p12Password = p12PasswordAgain = null;
        p12ShowPassword = false;
        p12DialogHidden = false;
    }

    private async Task DownloadP12Async()
    {
        if (selectedNode == null) return;

        if (P12PasswordsDiffer) return;

        var url = GetPfxDownloadUrl();
        if (p12IncludeChain) url += "?chain=true";
        var filePassword = p12Password;
        p12Password = p12PasswordAgain = null;

        p12DialogHidden = true;
        // The browser fetches the file itself, so a refusal would only show as a failed download. The check when the
        // dialog opened may have lapsed while it was open: confirm again, coming back to the dialog.
        if (!await KeyConfirmation.EnsureAsync(ReturnHere("p12"))) return;

        if (string.IsNullOrEmpty(filePassword))
        {
            await JS.InvokeVoidAsync("sigilDownloadFile", url);
            return;
        }

        // A password must not travel in an address, so this file is built here and handed to the browser.
        try
        {
            var result = await ExportService.ExportPfxAsync(
                selectedNode.Id, selectedNode.EntityType, p12IncludeChain, filePassword: filePassword);
            if (!result.Success)
            {
                ToastService.ShowError(result.Error ?? "Failed to export the P12.");
                return;
            }
            await JS.InvokeVoidAsync("sigilDownloadBase64", result.FileName,
                Convert.ToBase64String(result.PfxBytes!), "application/x-pkcs12");
        }
        catch (Exception ex) when (ex is OperatorVerificationRequiredException or OperatorAccessDeniedException)
        {
            ToastService.ShowError(ex.Message);
        }
    }

    private async Task CopyPrivateKeyAsync()
    {
        if (selectedNode == null) return;
        // Back with the certificate selected; copying to the clipboard needs a click, so it isn't redone for them.
        if (!await KeyConfirmation.EnsureAsync(ReturnHere(null))) return;

        var result = await ExportService.ExportPrivateKeyPemAsync(
            selectedNode.Id, selectedNode.EntityType);

        if (!result.Success)
        {
            ToastService.ShowError(result.Error ?? "Failed to export private key.");
            return;
        }

        await JS.InvokeVoidAsync("sigilCopyText", result.Pem);
        ToastService.ShowSuccess("Private key copied to clipboard (PKCS#8 PEM)");
    }

    private async Task CopyCertBase64Async()
    {
        if (selectedNode == null) return;

        var result = await ExportService.ExportCertificateDerBase64Async(
            selectedNode.Id, selectedNode.EntityType);

        if (!result.Success)
        {
            ToastService.ShowError(result.Error ?? "Failed to export certificate.");
            return;
        }

        await JS.InvokeVoidAsync("sigilCopyText", result.Pem);
        ToastService.ShowSuccess("Certificate base64 (DER) copied to clipboard");
    }

    private static string NodeColor(CertificateStatus status) => status switch
    {
        CertificateStatus.Expired => "#e94560",
        CertificateStatus.Revoked => "#9c27b0",
        CertificateStatus.Untrusted => "#d32f2f",
        CertificateStatus.Expiring => "#ff9800",
        CertificateStatus.Stale => "#2196f3",
        _ => ""
    };

    private static bool IsError(CertificateStatus status) =>
        status is CertificateStatus.Expired or CertificateStatus.Revoked or CertificateStatus.Untrusted or CertificateStatus.Stale;

    private static bool IsError(CertificateChainNodeViewModel node) => IsError(node.Status);

    /// <summary>
    /// The end-entity certificates under a CA, at any depth, and how many of them have expired or are
    /// about to. One whose expiry warning is off is counted but not as expired or expiring.
    /// </summary>
    private static (int Count, int Expired, int Expiring) SummarizeIssued(CertificateChainNodeViewModel ca)
    {
        int count = 0, expired = 0, expiring = 0;
        foreach (var child in ca.Children)
        {
            if (child.CertificateRole == "EndEntity")
            {
                count++;
                if (child.LeftToExpire) continue;
                if (child.Status == CertificateStatus.Expired) expired++;
                else if (child.Status == CertificateStatus.Expiring) expiring++;
            }
            else if (child.CertificateRole is "IntermediateCA" or "RootCA")
            {
                var under = SummarizeIssued(child);
                count += under.Count;
                expired += under.Expired;
                expiring += under.Expiring;
            }
        }
        return (count, expired, expiring);
    }

    private static string SummaryTitle((int Count, int Expired, int Expiring) held) =>
        $"{held.Count} {(held.Count == 1 ? "certificate" : "certificates")} issued under this CA"
        + (held.Expired > 0 ? $", {held.Expired} expired" : "")
        + (held.Expiring > 0 ? $", {held.Expiring} expiring" : "");

    /// <summary>Expired or expiring, with the expiry warning switched off: shown, but not as an alarm.</summary>
    private static bool IsQuietExpiry(CertificateChainNodeViewModel node) =>
        node.LeftToExpire && node.Status is CertificateStatus.Expired or CertificateStatus.Expiring;

    private static string NodeColor(CertificateChainNodeViewModel node) =>
        IsQuietExpiry(node) ? Sigyll.UI.Components.Shared.CertBadge.QuietColor : NodeColor(node.Status);

    private string GetPublicKeyInfo()
    {
        if (selectedCert == null) return "Unknown";
        return PqcAlgorithms.FormatPublicKey(selectedCert);
    }

    // --- Drag & drop import ---

    private Task OnFilesCompleted(IEnumerable<FluentInputFileEventArgs> files)
    {
        var uploaded = files.ToList();
        return UploadedFiles.UseAsync(uploaded.Select(f => f.LocalFile), () => ImportUploadedFilesAsync(uploaded));
    }

    private async Task ImportUploadedFilesAsync(List<FluentInputFileEventArgs> files)
    {
        importError = null;
        importErrors.Clear();
        alreadyPresent.Clear();
        refusedExisting = null;

        var fileList = files.Where(f => f.LocalFile != null && !string.IsNullOrEmpty(f.Name)).ToList();

        if (fileList.Count == 0) return;

        // Single file — use the interactive confirm dialog flow
        if (fileList.Count == 1)
        {
            var args = fileList[0];
            try
            {
                var fileBytes = await File.ReadAllBytesAsync(args.LocalFile!.FullName);
                await ProcessUploadedFile(fileBytes, args.Name);
            }
            catch (Exception ex)
            {
                importError = $"Failed to read '{args.Name}': {ex.Message}";
            }
            return;
        }

        // Multiple files — batch import without individual confirm dialogs
        await BatchImportFiles(fileList.Select(f => (f.LocalFile!.FullName, f.Name)).ToList());
    }

    private async Task OnFolderSelected(InputFileChangeEventArgs e)
    {
        importError = null;
        importErrors.Clear();
        alreadyPresent.Clear();
        refusedExisting = null;

        var validExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { ".pfx", ".p12", ".cer", ".crt", ".pem", ".der", ".crl" };

        var filesToProcess = new List<(string TempPath, string FileName)>();

        var tempFiles = new List<FileInfo?>();
        await UploadedFiles.UseAsync(tempFiles, async () =>
        {
            foreach (var file in e.GetMultipleFiles(500))
            {
                var ext = Path.GetExtension(file.Name).ToLowerInvariant();
                if (!validExtensions.Contains(ext)) continue;

                // Save browser file to temp
                var tempPath = Path.GetTempFileName();
                tempFiles.Add(new FileInfo(tempPath));
                try
                {
                    await using var stream = file.OpenReadStream(10 * 1024 * 1024);
                    await using var fs = File.Create(tempPath);
                    await stream.CopyToAsync(fs);
                    filesToProcess.Add((tempPath, file.Name));
                }
                catch (Exception ex)
                {
                    importErrors.Add($"Failed to read '{file.Name}': {ex.Message}");
                }
            }

            if (filesToProcess.Count > 0)
                await BatchImportFiles(filesToProcess);
        });
    }

    private async Task BatchImportFiles(List<(string FilePath, string FileName)> files)
    {
        isImportingBatch = true;
        importTotal = files.Count;
        importProgress = 0;
        int successCount = 0;

        // Read all files and detect roles so we can sort CAs before end-entity certs
        var fileEntries = new List<(byte[] Bytes, string FileName, int SortOrder)>();
        foreach (var (filePath, fileName) in files)
        {
            try
            {
                var fileBytes = await File.ReadAllBytesAsync(filePath);
                var ext = Path.GetExtension(fileName).ToLowerInvariant();

                int sortOrder;
                if (ext == ".crl")
                {
                    sortOrder = 3; // CRLs last
                }
                else if (ext is ".pfx" or ".p12")
                {
                    // Can't be read without its password; each one is asked for after the other files.
                    sortOrder = 2;
                }
                else
                {
                    // Quick-parse to detect role for sorting
                    var parsed = ParsingService.Parse(fileBytes, fileName);

                    if (parsed?.DetectedRole == DetectedCertRole.RootCa)
                        sortOrder = 0; // Roots first
                    else if (parsed?.DetectedRole == DetectedCertRole.IntermediateCa)
                        sortOrder = 1; // Then intermediates
                    else
                        sortOrder = 2; // End-entity certs after CAs
                    parsed?.Certificate.Dispose();
                }

                fileEntries.Add((fileBytes, fileName, sortOrder));
            }
            catch (Exception ex)
            {
                importErrors.Add($"Failed to read '{fileName}': {ex.Message}");
            }
        }

        var sorted = fileEntries.OrderBy(f => f.SortOrder).ToList();
        importTotal = sorted.Count;

        // First pass
        var retryList = new List<(byte[] Bytes, string FileName)>();
        foreach (var (fileBytes, fileName, _) in sorted)
        {
            importProgress++;
            StateHasChanged();

            try
            {
                var ext = Path.GetExtension(fileName).ToLowerInvariant();

                if (ext == ".crl")
                {
                    var result = await CrlImporter.ImportCrlAsync(fileBytes, fileName, TrustDomainId);
                    if (result.IsSuccess)
                        successCount++;
                    else
                        importErrors.Add($"{fileName}: {result.Error}");
                }
                else
                {
                    var errorCountBefore = importErrors.Count;
                    var imported = await TryAutoImportCert(fileBytes, fileName);
                    if (imported)
                        successCount++;
                    else if (importErrors.Count > errorCountBefore)
                        retryList.Add((fileBytes, fileName)); // Had an error (not just queued for password)
                }
            }
            catch (Exception ex)
            {
                importErrors.Add($"{fileName}: {ex.Message}");
            }
        }

        // Second pass: retry files that failed (CAs should now exist)
        if (retryList.Count > 0)
        {
            // Clear errors from first pass for files we're retrying
            var retryNames = retryList.Select(r => r.FileName).ToHashSet();
            importErrors.RemoveAll(e => retryNames.Any(n => e.StartsWith($"{n}:")));

            foreach (var (fileBytes, fileName) in retryList)
            {
                try
                {
                    var imported = await TryAutoImportCert(fileBytes, fileName);
                    if (imported)
                        successCount++;
                }
                catch (Exception ex)
                {
                    importErrors.Add($"{fileName}: {ex.Message}");
                }
            }
        }

        isImportingBatch = false;

        if (successCount > 0)
        {
            ToastService.ShowCopyableSuccess($"Imported {successCount} of {files.Count} files.");
            await LoadTrustDomainTreeAsync(TrustDomainId);
        }

        if (importErrors.Count > 0 && successCount == 0
            && pendingPasswordQueue.Count == 0 && pendingCaSelectQueue.Count == 0 && alreadyPresent.Count == 0)
        {
            importError = "No files were imported successfully.";
        }

        // Process queued PFX files that need manual password entry, then unmatched certs
        if (pendingPasswordQueue.Count > 0)
            ProcessNextPendingPassword();
        else if (pendingCaSelectQueue.Count > 0)
            ProcessNextPendingCaSelect();
    }

    private async Task<bool> TryAutoImportCert(byte[] fileBytes, string fileName)
    {
        var ext = Path.GetExtension(fileName).ToLowerInvariant();
        ParsedCertificate? parsed = null;
        string? usedPassword = null;

        if (ext is ".pfx" or ".p12")
        {
            // Never guessed: the operator gives every P12's password, after the other files.
            pendingPasswordQueue.Enqueue((fileBytes, fileName));
            return false;
        }
        else
        {
            parsed = ParsingService.Parse(fileBytes, fileName);
            if (parsed == null)
            {
                importErrors.Add($"{fileName}: Could not parse certificate");
                return false;
            }
        }

        try
        {
            var result = await ImportService.ImportParsedCertificateAsync(
                parsed, TrustDomainId, password: usedPassword, rawFileOverride: fileBytes);
            parsed.Certificate.Dispose();

            if (result.NeedsCaSelection)
            {
                pendingCaSelectQueue.Enqueue((fileBytes, fileName, usedPassword));
                return false;
            }

            if (result.AlreadyExists)
            {
                NoteAlreadyPresent(fileName, result);
                return false;
            }

            if (!result.Success)
                importErrors.Add($"{fileName}: {result.Error ?? "Import failed."}");
            return result.Success;
        }
        catch (Exception ex)
        {
            importErrors.Add($"{fileName}: {ex.Message}");
            parsed.Certificate.Dispose();
            return false;
        }
    }

    private async Task TriggerFolderUpload()
    {
        await JS.InvokeVoidAsync("sigilFolderUpload", "folder-input");
    }

    // --- Expiry warning (the stored flag is still named AutoRenew) ---

    private async Task ToggleAutoRenewAsync(bool enabled)
    {
        if (selectedNode == null) return;

        await ManagementService.SetAutoRenewAsync(selectedNode.Id, selectedNode.EntityType, enabled);
        selectedNodeAutoRenew = enabled;
        // The tree row is this same object, so its colour follows at once.
        selectedNode.LeftToExpire = !enabled;
    }

    // --- Vault backup opt-out ---

    private async Task ToggleBackupExcludedAsync(bool excluded)
    {
        if (selectedNode == null) return;

        await VaultExport.SetBackupExcludedAsync(selectedNode.EntityType, selectedNode.Id, excluded);
        selectedNodeBackupExcluded = excluded;
    }

    // --- Delete & Move ---

    private async Task ArchiveSelectedAsync()
    {
        if (selectedNode == null) return;

        var result = await DialogService.ShowConfirmationAsync(
            $"Archive '{selectedNode.Name}'? It will be hidden from the tree but preserved in the database.",
            "Confirm Archive", "Archive", "Cancel");

        if (result.Cancelled) return;

        var archiveResult = await ManagementService.ArchiveAsync(selectedNode.Id, selectedNode.EntityType);
        if (archiveResult.Success)
            ToastService.ShowCopyableSuccess($"Archived '{selectedNode.Name}'");
        else
            ToastService.ShowCopyableError(archiveResult.Error ?? "Archive failed.");

        await ClearSelectionAndReloadTreeAsync();
    }

    /// <summary>Why the certificate may not be deleted yet, or null. The service refuses it for the same reason.</summary>
    private static string? DeleteRefusal(CertificateChainNodeViewModel? node) =>
        node?.EntityType == "IssuedCertificate" ? CertificateManagementService.IssuedDeletionRefusal(node.IsRevoked, node.NotAfter) : null;

    /// <summary>
    /// An end-entity certificate under a revoked CA shows as revoked and can still be revoked itself, which it must
    /// be before it is deleted.
    /// </summary>
    private static bool CanStillBeRevoked(CertificateChainNodeViewModel node) =>
        node.Status != CertificateStatus.Revoked || (node.EntityType == "IssuedCertificate" && !node.IsRevoked);

    private async Task DeleteSelectedAsync()
    {
        if (selectedNode == null) return;
        // Deleting a certificate that holds a key destroys the key: confirm before the dialog, not after it.
        if (selectedNode.EntityType != "Crl" && SelectedNodeHoldsAKey
            && !await KeyConfirmation.EnsureAsync(ReturnHere("delete")))
            return;

        var impacts = selectedNode.EntityType switch
        {
            "CaCertificate" => await ManagementService.GetCaDeletionImpactAsync(selectedNode.Id),
            "IssuedCertificate" => await ManagementService.GetIssuedDeletionImpactAsync(selectedNode.Id),
            _ => new List<ImpactItem>()
        };

        ShowImpactDialog(
            title: $"Delete '{selectedNode.Name}'?",
            message: "This cannot be undone.",
            confirmLabel: "Delete Forever",
            impacts: impacts,
            onConfirm: ConfirmDeleteSelectedAsync);
    }

    private async Task ConfirmDeleteSelectedAsync()
    {
        if (selectedNode == null) return;

        var deleteResult = await ManagementService.DeleteAsync(selectedNode.Id, selectedNode.EntityType);

        if (deleteResult.Success)
        {
            if (deleteResult.Warning != null)
                ToastService.ShowCopyableWarning(deleteResult.Warning);
            ToastService.ShowCopyableSuccess($"Permanently deleted '{selectedNode.Name}'");
            await ClearSelectionAndReloadTreeAsync();
        }
        else
        {
            ToastService.ShowCopyableError(deleteResult.Error ?? "Delete failed.");
        }
    }

    private void ShowImpactDialog(string title, string message, string confirmLabel,
        List<ImpactItem> impacts, Func<Task> onConfirm)
    {
        impactDialogTitle = title;
        impactDialogMessage = message;
        impactDialogConfirmLabel = confirmLabel;
        impactDialogImpacts = impacts;
        impactDialogOnConfirm = onConfirm;
        impactDialogBusy = false;
        impactDialogHidden = false;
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

    private void OnImpactDialogCancel()
    {
        impactDialogHidden = true;
    }

    private async Task ClearSelectionAndReloadTreeAsync()
    {
        selectedTreeItem = null;
        selectedNode = null;
        selectedCert?.Dispose();
        selectedCert = null;
        selectedCrl = null;
        chainValidation = null;
        tefcaResults = null;
        asn1Root = null;
        CloseIssuerDetails();

        await LoadTrustDomainTreeAsync(TrustDomainId);
    }

    private void ShowMoveDialog()
    {
        moveTargetTrustDomain = null;
        moveDialogHidden = false;
    }

    private async Task MoveSelectedAsync()
    {
        if (selectedNode == null || moveTargetTrustDomain == null) return;

        var moveResult = await ManagementService.MoveAsync(
            selectedNode.Id, selectedNode.EntityType, moveTargetTrustDomain.Id);

        moveDialogHidden = true;

        if (moveResult.Success)
        {
            ToastService.ShowCopyableSuccess($"Moved '{selectedNode.Name}' to '{moveTargetTrustDomain.Name}'");
            selectedNode = null;
            selectedCert?.Dispose();
            selectedCert = null;
            chainValidation = null;
            await LoadTrustDomainTreeAsync(TrustDomainId);
        }
        else
        {
            ToastService.ShowCopyableError(moveResult.Error ?? "Move failed.");
        }
    }

    private async Task ProcessUploadedFile(byte[] fileBytes, string fileName)
    {
        // A zip another Sigyll exported: a CA export goes into the trust domain that is open, a trust domain
        // export becomes a new one.
        if (Shared.TreeImportDialog.LooksLikeExport(fileName, fileBytes))
        {
            await treeImportDialog.ShowAsync(fileBytes, fileName,
                TrustDomainId > 0 ? TrustDomainId : null, selectedTrustDomain?.Name);
            return;
        }

        var ext = Path.GetExtension(fileName).ToLowerInvariant();

        if (ext == ".crl")
        {
            await ImportCrlAsync(fileBytes, fileName);
            return;
        }

        if (ext is ".pfx" or ".p12")
        {
            // Never guessed: the operator gives the password (an empty one is allowed), and the confirmed import
            // stores and opens the file with what they typed.
            pendingFileBytes = fileBytes;
            pendingFileName = fileName;
            pfxPassword = string.Empty;
            passwordError = null;
            passwordDialogHidden = false;
        }
        else
        {
            var parsed = ParsingService.Parse(fileBytes, fileName);
            if (parsed != null)
            {
                await ShowConfirmDialogAsync(parsed);
            }
            else
            {
                importError = $"Could not parse certificate from '{fileName}'. Ensure it is a valid certificate file.";
            }
        }
    }

    private void ProcessNextPendingPassword()
    {
        if (pendingPasswordQueue.Count == 0)
        {
            // Password queue done — process any unmatched certs
            if (pendingCaSelectQueue.Count > 0)
                ProcessNextPendingCaSelect();
            return;
        }

        var (bytes, name) = pendingPasswordQueue.Dequeue();
        pendingFileBytes = bytes;
        pendingFileName = name;
        pfxPassword = string.Empty;
        passwordError = null;
        passwordDialogHidden = false;
    }

    private async Task ImportWithPasswordAsync()
    {
        if (pendingFileBytes == null) return;

        passwordError = null;
        var parsed = ParsingService.Parse(pendingFileBytes, pendingFileName, pfxPassword);
        if (parsed != null)
        {
            passwordDialogHidden = true;
            passwordError = null;
            pendingFileBytes = null;

            // In batch mode (queue has items or came from batch), auto-import
            if (pendingPasswordQueue.Count > 0)
            {
                await TryAutoImportCertWithParsed(parsed, pendingFileName, pfxPassword);
                await LoadTrustDomainTreeAsync(TrustDomainId);
                ProcessNextPendingPassword();
            }
            else
            {
                await ShowConfirmDialogAsync(parsed);
            }
        }
        else
        {
            // Keep dialog open — let user retry with a different password
            passwordError = "Incorrect password. Try again.";
            pfxPassword = string.Empty;
        }
    }

    private async Task SkipPasswordFile()
    {
        passwordDialogHidden = true;
        passwordError = null;
        importErrors.Add($"{pendingFileName}: Skipped (no password provided)");
        pendingFileBytes = null;
        ProcessNextPendingPassword();
    }

    private void CancelPasswordDialog()
    {
        passwordDialogHidden = true;
        passwordError = null;
        pendingFileBytes = null;
        pendingPasswordQueue.Clear();
    }

    private async Task TryAutoImportCertWithParsed(ParsedCertificate parsed, string fileName, string password)
    {
        try
        {
            var result = await ImportService.ImportParsedCertificateAsync(
                parsed, TrustDomainId, password: password);

            if (result.NeedsCaSelection)
            {
                pendingCaSelectQueue.Enqueue((parsed.RawFileBytes ?? Array.Empty<byte>(), fileName, password));
                parsed.Certificate.Dispose();
                return;
            }

            parsed.Certificate.Dispose();
            if (result.AlreadyExists)
            {
                NoteAlreadyPresent(fileName, result);
                return;
            }

            if (!result.Success)
            {
                importErrors.Add($"{fileName}: {result.Error ?? "Import failed."}");
                return;
            }

            ToastService.ShowCopyableSuccess(result.KeyPairedFrom != null
                ? $"Imported '{fileName}' and paired it with the private key of '{result.KeyPairedFrom}'"
                : $"Imported '{fileName}'");
        }
        catch (Exception ex)
        {
            importErrors.Add($"{fileName}: {ex.Message}");
            parsed.Certificate.Dispose();
        }
    }

    private async Task ShowConfirmDialogAsync(ParsedCertificate parsed)
    {
        parsedCert = parsed;
        importName = Path.GetFileNameWithoutExtension(parsed.FileName);
        matchedParentCaId = null;
        chainMatchDescription = null;

        // Try to find where this cert fits in the existing chain
        if (parsed.DetectedRole != DetectedCertRole.RootCa && parsed.AuthorityKeyIdentifier != null)
        {
            await using var db = await DbFactory.CreateDbContextAsync();

            var matchingCa = await db.CaCertificates
                .Where(ca => ca.TrustDomainId == TrustDomainId)
                .ToListAsync();

            foreach (var ca in matchingCa)
            {
                // Load the CA cert to get its SKI
                try
                {
                    var caCert = X509Certificate2.CreateFromPem(ca.X509CertificatePem);
                    var skiExt = caCert.Extensions["2.5.29.14"];
                    if (skiExt != null)
                    {
                        var ski = new X509SubjectKeyIdentifierExtension(skiExt, skiExt.Critical);
                        if (ski.SubjectKeyIdentifier == parsed.AuthorityKeyIdentifier)
                        {
                            matchedParentCaId = ca.Id;
                            chainMatchDescription = $"Issued by: {ca.Name} ({ca.Subject})";
                            break;
                        }
                    }
                    caCert.Dispose();
                }
                catch { }
            }

            if (matchedParentCaId == null)
            {
                chainMatchDescription = parsed.DetectedRole == DetectedCertRole.IntermediateCa
                    ? "No matching issuer found in this trust domain. Will be added without a parent."
                    : "No matching issuer found in this trust domain. CA certificates carried in the file are imported first; without them you'll be asked to pick the issuing CA.";
            }
        }

        confirmDialogHidden = false;
        StateHasChanged();
    }

    private async Task ConfirmImportAsync()
    {
        if (parsedCert == null || string.IsNullOrWhiteSpace(importName)) return;

        try
        {
            var result = await ImportService.ImportParsedCertificateAsync(
                parsedCert, TrustDomainId,
                name: importName,
                password: pfxPassword,
                issuingCaId: matchedParentCaId);

            if (result.NeedsCaSelection)
            {
                confirmDialogHidden = true;
                pendingCaSelectParsed = parsedCert;
                parsedCert = null;
                await ShowCaSelectDialog(
                    pendingCaSelectParsed.RawFileBytes,
                    pendingCaSelectParsed.FileName,
                    pendingCaSelectParsed.HasPrivateKey ? pfxPassword : null);
                return;
            }

            confirmDialogHidden = true;
            var parsedName = parsedCert?.FileName ?? importName;
            parsedCert?.Certificate.Dispose();
            parsedCert = null;

            refusedExisting = null;
            if (result.AlreadyExists)
            {
                // Nothing new: say so, say where it is, and select it.
                showDropZone = true;
                importError = null;
                alreadyPresent.Clear();
                var message = AlreadyPresentMessage(parsedName, result);
                alreadyPresent.Add((message, result.ExistingLocation!));
                ToastService.ShowCopyableWarning(message);
                await LoadTrustDomainTreeAsync(TrustDomainId);
                await ShowExistingAsync(result.ExistingLocation!);
            }
            else if (result.Success)
            {
                showDropZone = false;
                importError = null;
                ToastService.ShowCopyableSuccess(result.KeyPairedFrom != null
                    ? $"Certificate '{importName}' imported and paired with the private key of '{result.KeyPairedFrom}'."
                    : $"Certificate '{importName}' imported successfully.");
                await LoadTrustDomainTreeAsync(TrustDomainId);
            }
            else
            {
                // The import area stays open so the reason stays in view, and a toast says it as well.
                showDropZone = true;
                importError = result.Error ?? "Import failed.";
                refusedExisting = result.ExistingLocation;
                ToastService.ShowCopyableError(importError);
            }
        }
        catch (Exception ex)
        {
            showDropZone = true;
            importError = $"Import failed: {ex.Message}";
            confirmDialogHidden = true;
            ToastService.ShowCopyableError(importError);
        }
    }

    /// <summary>"x.p12 is already present: 'name' in trust domain 'T', at Root › Sub › name. …"</summary>
    private static string AlreadyPresentMessage(string fileName, SingleImportResult result)
    {
        var location = result.ExistingLocation!;
        var outcome = result.KeyAdded
            ? "Its private key was missing there and has been added from the file."
            : "Nothing new was imported.";
        return $"{fileName} is already present: '{location.Name}' in {location.Describe()}. {outcome}";
    }

    private void NoteAlreadyPresent(string fileName, SingleImportResult result) =>
        alreadyPresent.Add((AlreadyPresentMessage(fileName, result), result.ExistingLocation!));

    /// <summary>Selects a stored certificate: in this trust domain's tree, or by opening its own trust domain.</summary>
    private async Task ShowExistingAsync(CertificateLocation location)
    {
        if (location.TrustDomainId == TrustDomainId)
        {
            if (FindNodeByThumbprint(treeNodes, location.Thumbprint) is { } node)
            {
                ExpandPathTo(node);
                await SelectNode(node);
                pendingHighlight = true;
            }
            return;
        }

        Navigation.NavigateTo(
            $"/trust-domains/{location.TrustDomainId}?thumbprint={Uri.EscapeDataString(location.Thumbprint)}", forceLoad: true);
    }

    private async Task ImportCrlAsync(byte[] crlBytes, string fileName)
    {
        var result = await CrlImporter.ImportCrlAsync(crlBytes, fileName, TrustDomainId);

        if (!result.IsSuccess)
        {
            importError = result.Error;
            return;
        }

        showDropZone = false;
        var sigStatus = result.SignatureValid ? "signature valid" : "signature INVALID";
        var nextUpdateStr = result.NextUpdate.HasValue ? TimeDisplay.FormatShort(result.NextUpdate.Value) : "unknown";
        ToastService.ShowCopyableSuccess(
            $"CRL #{result.CrlNumber} imported ({sigStatus}): {result.RevokedCount} revocation(s), next update {nextUpdateStr}");
    }

    private void CancelConfirmDialog()
    {
        confirmDialogHidden = true;
        parsedCert?.Certificate.Dispose();
        parsedCert = null;
    }

    private static string GetRoleBadgeColor(DetectedCertRole role) => role switch
    {
        DetectedCertRole.RootCa => "var(--sg-tag)",
        DetectedCertRole.IntermediateCa => "#1976d2",
        DetectedCertRole.EndEntity => "#666",
        _ => "#666"
    };

    // --- CA selection for unmatched certs ---

    private async Task LoadAvailableCasAsync()
    {
        await using var db = await DbFactory.CreateDbContextAsync();
        availableCas = await db.CaCertificates
            .Where(ca => ca.TrustDomainId == TrustDomainId)
            .OrderBy(ca => ca.ParentId == null ? 0 : 1) // Roots first
            .ThenBy(ca => ca.Name)
            .Select(ca => new CaSelectOption
            {
                Id = ca.Id,
                Name = ca.Name,
                Subject = ca.Subject,
                IsRoot = ca.ParentId == null
            })
            .ToListAsync();
    }

    private async Task ShowCaSelectDialog(byte[] fileBytes, string fileName, string? password)
    {
        await LoadAvailableCasAsync();

        if (availableCas.Count == 0)
        {
            importErrors.Add($"{fileName}: No CAs exist in this trustDomain to assign under");
            return;
        }

        pendingFileBytes = fileBytes;
        pendingFileName = fileName;
        pfxPassword = password ?? string.Empty;
        selectedCaForAssignment = null;
        caSelectDialogHidden = false;
        StateHasChanged();
    }

    private async void ProcessNextPendingCaSelect()
    {
        if (pendingCaSelectQueue.Count == 0) return;

        var (bytes, name, password) = pendingCaSelectQueue.Dequeue();
        pendingCaSelectParsed = null; // Batch items need re-parse
        await ShowCaSelectDialog(bytes, name, password);
    }

    private async Task ConfirmCaAssignmentAsync()
    {
        if (selectedCaForAssignment == null) return;

        // Use pre-parsed cert if available, otherwise re-parse from bytes
        var parsed = pendingCaSelectParsed;
        if (parsed == null && pendingFileBytes != null)
        {
            var ext = Path.GetExtension(pendingFileName).ToLowerInvariant();
            parsed = ext is ".pfx" or ".p12"
                ? ParsingService.Parse(pendingFileBytes, pendingFileName, pfxPassword)
                : ParsingService.Parse(pendingFileBytes, pendingFileName);
        }

        if (parsed == null)
        {
            ToastService.ShowCopyableError($"Could not parse '{pendingFileName}'");
            caSelectDialogHidden = true;
            pendingCaSelectParsed = null;
            ProcessNextPendingCaSelect();
            return;
        }

        try
        {
            await SaveWithCaAssignmentAsync(parsed);
        }
        catch (Exception ex)
        {
            ToastService.ShowCopyableError($"Import failed: {ex.Message}");
            parsed.Certificate.Dispose();
        }
        pendingCaSelectParsed = null;

        caSelectDialogHidden = true;
        pendingFileBytes = null;

        if (pendingCaSelectQueue.Count > 0)
        {
            ProcessNextPendingCaSelect();
        }
        else
        {
            await LoadTrustDomainTreeAsync(TrustDomainId);
        }
    }

    private async Task SaveWithCaAssignmentAsync(ParsedCertificate parsed)
    {
        var result = await ImportService.ImportParsedCertificateAsync(
            parsed, TrustDomainId,
            name: Path.GetFileNameWithoutExtension(pendingFileName),
            password: pfxPassword,
            issuingCaId: selectedCaForAssignment!.Id,
            rawFileOverride: pendingFileBytes);

        parsed.Certificate.Dispose();

        if (result.AlreadyExists)
        {
            ToastService.ShowCopyableWarning(AlreadyPresentMessage(pendingFileName, result));
        }
        else if (result.Success)
        {
            var paired = result.KeyPairedFrom != null ? $" (private key paired from '{result.KeyPairedFrom}')" : "";
            ToastService.ShowCopyableSuccess(
                $"'{result.ImportedName}' assigned under '{selectedCaForAssignment!.Name}'{paired}");
        }
        else
        {
            ToastService.ShowCopyableError(result.Error ?? "Import failed.");
        }
    }

    private void SkipCaAssignment()
    {
        caSelectDialogHidden = true;
        importErrors.Add($"{pendingFileName}: Skipped (no CA selected)");
        pendingFileBytes = null;
        ProcessNextPendingCaSelect();
    }

    private void CancelCaAssignment()
    {
        caSelectDialogHidden = true;
        pendingFileBytes = null;
        pendingCaSelectQueue.Clear();
    }

    // Issuer detail state
    private X509Certificate2? issuerCert;
    private CertificateChainNodeViewModel? issuerNode;
    private Asn1Node? issuerAsn1Root;

    // Issuance constants
    private static readonly SanType[] sanTypeOptions = Enum.GetValues<SanType>();

    private static string GetSanPlaceholder(SanType type) => type switch
    {
        SanType.Uri => "https://example.com/fhir/r4",
        SanType.Dns => "example.com",
        SanType.Email => "admin@example.com",
        SanType.IpAddress => "192.168.1.1",
        SanType.Npi => "1234567893 (10-digit NPI)",
        _ => ""
    };

    // --- Issuer Navigation Methods ---

    private async Task UpdateTreeHighlightsAsync()
    {
        try
        {
            // A certificate or CRL has no row of its own: the CA that holds it is the one marked.
            var marked = selectedNode == null || IsCaNode(selectedNode)
                ? selectedNode
                : AncestorsOf(selectedNode).LastOrDefault();
            var selectedId = trustDomainSelected ? TrustDomainNodeId
                : marked != null ? $"tree-{marked.Thumbprint}" : null;
            var issuerId = issuerNode != null ? $"tree-{issuerNode.Thumbprint}" : null;
            await JS.InvokeVoidAsync("sigilHighlightTree", selectedId, issuerId);
        }
        catch { /* JS not ready yet */ }
    }

    private string GetTreeItemCrlStyle(CertificateChainNodeViewModel node)
    {
        if (IsError(node))
            return $"color: {NodeColor(node)};";
        return "font-style: italic; opacity: 0.8;";
    }

    private async Task LoadIssuerDetailsAsync()
    {
        if (selectedCert == null) return;
        await LoadIssuerByCert(selectedCert);
    }

    private async Task LoadIssuerOfIssuerDetailsAsync()
    {
        if (issuerCert == null || issuerCert.Subject == issuerCert.Issuer) return;

        // The current issuer becomes the selected cert, and we load its issuer
        var prevIssuer = issuerCert;

        // Find the node for the current issuer and make it the primary selection
        var issuerThumbprint = issuerCert.Thumbprint;
        var node = FindNodeByThumbprint(treeNodes, issuerThumbprint);
        if (node != null)
        {
            await SelectNode(node);
        }

        // Now load the issuer of that cert
        await LoadIssuerByCert(selectedCert!);
    }

    private async Task LoadIssuerByCert(X509Certificate2 cert)
    {
        CloseIssuerDetails();

        if (cert.Subject == cert.Issuer) return; // self-signed, no parent

        // Find issuer by AKI → SKI match, or by DN match
        await using var db = await DbFactory.CreateDbContextAsync();

        var akiValue = GetAkiKeyId(cert);
        CaCertificate? issuerEntity = null;

        if (akiValue != null)
        {
            // Find CA whose SKI matches our AKI
            var cas = await db.CaCertificates
                .Where(ca => ca.TrustDomainId == TrustDomainId)
                .ToListAsync();

            foreach (var ca in cas)
            {
                try
                {
                    using var caCert = X509Certificate2.CreateFromPem(ca.X509CertificatePem);
                    var ski = caCert.Extensions["2.5.29.14"];
                    if (ski != null)
                    {
                        var skiHex = Convert.ToHexString(ski.RawData.AsSpan(2));
                        if (string.Equals(skiHex, akiValue, StringComparison.OrdinalIgnoreCase))
                        {
                            issuerEntity = ca;
                            break;
                        }
                    }
                }
                catch { }
            }
        }

        if (issuerEntity == null)
        {
            // Fallback: match by issuer DN
            var cas = await db.CaCertificates
                .Where(ca => ca.TrustDomainId == TrustDomainId && ca.Subject == cert.Issuer)
                .ToListAsync();

            issuerEntity = cas.FirstOrDefault();
        }

        if (issuerEntity == null) return;

        try
        {
            issuerCert = X509Certificate2.CreateFromPem(issuerEntity.X509CertificatePem);
            issuerAsn1Root = Asn1Parser.ParsePem(issuerEntity.X509CertificatePem);
            issuerNode = FindNodeByThumbprint(treeNodes, issuerEntity.Thumbprint);
        }
        catch { }

        StateHasChanged();
        await UpdateTreeHighlightsAsync();
    }

    private void CloseIssuerDetails()
    {
        issuerCert?.Dispose();
        issuerCert = null;
        issuerNode = null;
        issuerAsn1Root = null;
    }

    private async Task CloseIssuerDetailsAsync()
    {
        CloseIssuerDetails();
        await UpdateTreeHighlightsAsync();
    }

    private static string? GetAkiKeyId(X509Certificate2 cert)
    {
        var akiExt = cert.Extensions["2.5.29.35"];
        if (akiExt == null || akiExt.RawData.Length < 6) return null;

        // AKI is a SEQUENCE containing [0] KeyIdentifier (tag 0x80)
        // Simple parse: skip SEQUENCE header, look for tag 0x80
        var data = akiExt.RawData;
        for (int i = 0; i < data.Length - 2; i++)
        {
            if (data[i] == 0x80)
            {
                int len = data[i + 1];
                if (i + 2 + len <= data.Length)
                {
                    return Convert.ToHexString(data.AsSpan(i + 2, len));
                }
            }
        }

        return null;
    }

    private static CertificateChainNodeViewModel? FindNodeByThumbprint(
        List<CertificateChainNodeViewModel> nodes, string thumbprint)
    {
        foreach (var node in nodes)
        {
            if (string.Equals(node.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase))
                return node;

            var found = FindNodeByThumbprint(node.Children, thumbprint);
            if (found != null) return found;
        }

        return null;
    }

    private string GetIssuerPublicKeyInfo()
    {
        if (issuerCert == null) return "";
        return PqcAlgorithms.FormatPublicKey(issuerCert);
    }

    // --- Issuance Methods ---

    private async Task ShowIssuanceDialog(int? issuingCaId, string? issuingCaName)
    {
        isRenewMode = false;
        renewalSeedPending = false;
        noCompatibleRenewalProfile = false;
        renewalOfCertificateId = null;
        urlChangeWarnings.Clear();
        issuingCaIdForIssuance = issuingCaId;
        issuingCaNameForIssuance = issuingCaName;
        issuingCaNotAfter = null;
        issuerAddresses = CaAddressSet.None;
        missingCaAddress = null;
        newCaAddressesEdited = false;
        newCaAddresses = new();

        await using var db = await DbFactory.CreateDbContextAsync();
        issuanceBaseUrls = await CaAddresses.BaseUrlsAsync(db, TrustDomainId);
        optionalSanTypes = (await Sigyll.Common.Services.Frameworks.AdoptedFrameworks.LoadAsync(db, TrustDomainId)).OptionalSanTypes;

        // Load issuing CA's NotAfter to clamp validity, and the addresses its certificates name
        if (issuingCaId.HasValue)
        {
            var ca = await db.CaCertificates.FindAsync(issuingCaId.Value);
            issuingCaNotAfter = ca?.NotAfter;
            if (ca != null)
            {
                await CaAddresses.EnsureFilledAsync(db, ca);
                issuerAddresses = await CaAddresses.OfAsync(db, ca.Id);
            }
        }

        // Only the profiles this trust domain offers: the CA refuses any other.
        var allProfiles = await TrustDomainProfiles.OfferedIn(db, TrustDomainId)
            .Include(t => t.SanLists)
            .OrderBy(t => t.CertificateType)
            .ThenBy(t => t.Name)
            .ToListAsync();

        if (issuingCaId == null)
        {
            // Self-signed root only
            availableProfiles = allProfiles
                .Where(t => t.CertificateType == CertificateType.RootCa)
                .ToList();
        }
        else
        {
            // Intermediate + end-entity profiles
            availableProfiles = allProfiles
                .Where(t => t.CertificateType != CertificateType.RootCa)
                .ToList();
        }

        selectedProfile = availableProfiles.FirstOrDefault();
        OnProfileSelected(selectedProfile);

        issuanceSans.Clear();
        issuanceKeyStorage = "local";
        issuanceCertName = string.Empty;
        issuanceSubjectDn = string.Empty;
        isIssuing = false;

        var cacheKey = PasswordCacheKey(issuingCaId);
        var cached = PasswordCache.Get(cacheKey);
        if (!string.IsNullOrEmpty(cached))
        {
            issuancePfxPassword = cached;
            rememberIssuancePassword = true;
        }
        else
        {
            issuancePfxPassword = string.Empty;
            rememberIssuancePassword = false;
        }

        issuanceDialogHidden = false;
    }

    private static string PasswordCacheKey(int? issuingCaId) =>
        issuingCaId.HasValue ? $"ca-{issuingCaId.Value}" : "root-ca";

    /// <summary>From the issuance dialog's "no Base URLs" warning: closes it and opens the trust domain's settings.</summary>
    private void EditTrustDomainFromIssuance()
    {
        issuanceDialogHidden = true;
        EditTrustDomain();
    }

    // --- The trust domain itself: add, edit, delete ---

    private void EditTrustDomain()
    {
        if (trustDomainDetails != null)
            trustDomainEditor.ShowEdit(trustDomainDetails);
    }

    private async Task OnTrustDomainAddedAsync(int trustDomainId)
    {
        await LoadTrustDomainListAsync();
        showDropZone = false;
        await OnTrustDomainSelected(trustDomainList.FirstOrDefault(c => c.Id == trustDomainId));
    }

    private async Task OnTrustDomainSavedAsync(int trustDomainId)
    {
        await LoadTrustDomainListAsync();
        if (trustDomainId != TrustDomainId) return;
        selectedTrustDomain = trustDomainList.FirstOrDefault(c => c.Id == trustDomainId);
        await LoadTrustDomainTreeAsync(trustDomainId);
    }

    private async Task DeleteTrustDomainAsync()
    {
        if (TrustDomainId <= 0) return;
        // Counted now, not when the tree was loaded: an import since then must not slip past the confirmation.
        var trustDomain = await TrustDomainService.GetAsync(TrustDomainId);
        if (trustDomain == null) return;

        // Its certificates, and the private keys they hold, go with it: confirm before the dialog, not after it.
        if (trustDomain.TotalCertCount > 0
            && !await KeyConfirmation.EnsureAsync($"/trust-domains/{trustDomain.Id}?then=delete-trust-domain"))
            return;

        ShowImpactDialog(
            title: $"Delete trust domain '{trustDomain.Name}'?",
            message: "All certificates, CRLs, and revocation records in this trust domain will be permanently deleted. This cannot be undone.",
            confirmLabel: "Delete Trust Domain",
            impacts: await TrustDomainService.GetDeletionImpactAsync(trustDomain.Id),
            onConfirm: () => ConfirmDeleteTrustDomainAsync(trustDomain.Id, trustDomain.Name));
    }

    private async Task ConfirmDeleteTrustDomainAsync(int trustDomainId, string name)
    {
        await TrustDomainService.DeleteAsync(trustDomainId);
        ToastService.ShowCopyableSuccess($"Deleted trust domain '{name}'");

        await LoadTrustDomainListAsync();
        TrustDomainId = 0;
        shownTrustDomainId = 0;
        loadedTreeTrustDomainId = 0;
        selectedTrustDomain = null;
        selectedTrustDomainName = string.Empty;
        trustDomainDetails = null;
        trustDomainSelected = false;
        treeNodes = new();
        RecomputeVisibleNodes();
        selectedTreeItem = null;
        selectedNode = null;
        selectedCert?.Dispose();
        selectedCert = null;
        selectedCrl = null;
        chainValidation = null;
        tefcaResults = null;
        asn1Root = null;
        CloseIssuerDetails();
        pendingVaultUpdates = [];
        showDropZone = false;
        Navigation.NavigateTo("/trust-domains", replace: true);
    }

    private async Task CheckRemoteKeysAsync(List<CertificateChainNodeViewModel> roots)
    {
        var vaultNodes = new List<CertificateChainNodeViewModel>();
        CollectVaultNodes(roots, vaultNodes);
        if (vaultNodes.Count == 0) return;

        // Probe each key in parallel
        var tasks = vaultNodes.Select(async node =>
        {
            if (string.IsNullOrEmpty(node.KeyIdentifier)) return;
            var exists = await VaultTransitProvider.KeyExistsAsync(node.KeyIdentifier);
            node.RemoteKeyMissing = !exists;
        });

        try
        {
            await Task.WhenAll(tasks);
            treeVersion++;
            await InvokeAsync(StateHasChanged);
        }
        catch
        {
            // Best-effort check — UI shouldn't break if Vault is unreachable
        }
    }

    private static void CollectVaultNodes(List<CertificateChainNodeViewModel> nodes, List<CertificateChainNodeViewModel> sink)
    {
        foreach (var node in nodes)
        {
            if (node.KeyStorage == "vault-transit" && !string.IsNullOrEmpty(node.KeyIdentifier))
                sink.Add(node);
            CollectVaultNodes(node.Children, sink);
        }
    }

    private void OnProfileSelected(CertificateProfile? profile)
    {
        selectedProfile = profile;
        issuanceKeyAlgorithm = profile == null ? null : ProfileKeys.DefaultOf(profile);
        if (profile == null) return;

        // Both dates from one reading of the clock: the profile's days are the longest the certificate may be valid.
        var now = DateTime.UtcNow;
        issuanceNotBeforeNullable = now;
        var desiredNotAfter = now.AddDays(profile.ValidityDays);
        if (issuingCaNotAfter.HasValue && desiredNotAfter > issuingCaNotAfter.Value)
            desiredNotAfter = issuingCaNotAfter.Value;
        issuanceNotAfterNullable = desiredNotAfter;

        var validator = IssuanceService.Validator;
        // What the issuance core will write: the issuing CA's own addresses, where the profile includes them.
        // A self-signed certificate has no issuer to point at.
        var hasIssuer = issuingCaIdForIssuance.HasValue;
        var newCdpUrls = hasIssuer && profile.IncludeCdp ? issuerAddresses.Written(CaAddressKind.Crl).ToList() : new List<string>();
        var newAiaUrls = hasIssuer && profile.IncludeAia ? issuerAddresses.Written(CaAddressKind.Certificate).ToList() : new List<string>();
        derivedCdpUrls = newCdpUrls;
        derivedAiaUrls = newAiaUrls;

        urlChangeWarnings.Clear();

        var lacking = !hasIssuer ? null
            : profile.IncludeCdp && newCdpUrls.Count == 0 ? "a CRL address"
            : profile.IncludeAia && newAiaUrls.Count == 0 ? "an issuer address"
            : null;
        missingCaAddress = lacking == null ? null
            : $"Profile '{profile.Name}' includes {lacking}, and {issuingCaNameForIssuance} has none to write into certificates. " +
              "Close this dialog, open that CA and set one under Published addresses, or choose a profile without it.";

        if (isRenewMode && renewalOriginalCdpUrls.Count + renewalOriginalAiaUrls.Count > 0)
        {
            var warnings = validator.CompareTemplateUrls(
                renewalOriginalCdpUrls, renewalOriginalAiaUrls,
                newCdpUrls, newAiaUrls);
            urlChangeWarnings.AddRange(warnings.Select(w => w.Message));
        }

        if (isRenewMode)
        {
            if (renewalSeedPending)
            {
                issuanceSubjectDn = renewalSubjectDn;
                issuanceSans = renewalSans.Select(s => new IssuanceSanEntry { Type = s.Type, Value = s.Value }).ToList();
                renewalSeedPending = false;
            }
        }
        else
        {
            if (string.IsNullOrWhiteSpace(issuanceSubjectDn))
                issuanceSubjectDn = profile.SubjectTemplate ?? string.Empty;

            var hasUserSans = issuanceSans.Any(s => !string.IsNullOrWhiteSpace(s.Value));
            if (!hasUserSans)
            {
                issuanceSans.Clear();
                if (!string.IsNullOrWhiteSpace(profile.SubjectAltNameTypes))
                {
                    foreach (var sanType in profile.SubjectAltNameTypes.Split(';', StringSplitOptions.RemoveEmptyEntries))
                    {
                        var type = IssuanceValidator.ParseSanTypeToken(sanType) ?? SanType.Uri;
                        issuanceSans.Add(new IssuanceSanEntry { Type = type, Value = string.Empty });
                    }
                }
            }
        }

        profileSanLists = profile.SanLists?.Where(s => s != null).ToList() ?? new();
    }

    private async Task EnsureProfileSanListsLoadedAsync(CertificateProfile profile)
    {
        if (profile.SanLists != null && profile.SanLists.Count > 0) return;

        await using var db = await DbFactory.CreateDbContextAsync();
        var loaded = await db.CertificateProfiles
            .Include(t => t.SanLists)
            .FirstOrDefaultAsync(t => t.Id == profile.Id);

        if (loaded?.SanLists != null)
        {
            profile.SanLists = loaded.SanLists;
            profileSanLists = loaded.SanLists.ToList();
        }
    }

    private void ShowSanListPickerDialog(SanList list)
    {
        sanListForPicker = list;
        sanPickerSelectAll = false;
        sanPickerItems.Clear();

        foreach (var part in list.Items.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var colonIdx = part.IndexOf(':');
            if (colonIdx > 0)
            {
                var typeName = part[..colonIdx];
                var value = part[(colonIdx + 1)..];
                var sanType = IssuanceValidator.ParseSanTypeToken(typeName) ?? SanType.Uri;
                var alreadyAdded = issuanceSans.Any(s => s.Type == sanType && s.Value == value);
                sanPickerItems.Add(new SanListPickerItem { Type = sanType, Value = value, Selected = alreadyAdded });
            }
        }

        sanPickerDialogHidden = false;
    }

    private void ToggleSanPickerSelectAll(bool selectAll)
    {
        sanPickerSelectAll = selectAll;
        foreach (var item in sanPickerItems)
            item.Selected = selectAll;
    }

    private void ApplySanListPicker()
    {
        foreach (var item in sanPickerItems)
        {
            var exists = issuanceSans.Any(s => s.Type == item.Type && s.Value == item.Value);
            if (item.Selected && !exists)
                issuanceSans.Add(new IssuanceSanEntry { Type = item.Type, Value = item.Value });
            else if (!item.Selected && exists)
            {
                var match = issuanceSans.First(s => s.Type == item.Type && s.Value == item.Value);
                issuanceSans.Remove(match);
            }
        }

        sanPickerDialogHidden = true;
    }

    private void AddSanEntry()
    {
        // Start on a type the profile takes.
        var listed = IssuanceValidator.ParseSanTypes(selectedProfile?.SubjectAltNameTypes);
        issuanceSans.Add(new IssuanceSanEntry { Type = listed.Any() ? listed.First() : SanType.Uri, Value = string.Empty });
    }

    /// <summary>Why the CA would refuse the names for their type, or null when the selected profile takes them all.</summary>
    private string? UnlistedSanError() => selectedProfile == null ? null
        : IssuanceValidator.UnlistedNamesRefusal(
            selectedProfile, issuanceSans.Select(s => new SanEntry(s.Type, s.Value)), optionalSanTypes);

    /// <summary>
    /// SAN types the selected profile declares that have no non-empty entry yet.
    /// Each declared type is required at issuance.
    /// </summary>
    private List<SanType> MissingRequiredSanTypes()
    {
        if (selectedProfile == null) return [];
        return IssuanceValidator.FindMissingSanTypes(
            selectedProfile.SubjectAltNameTypes,
            issuanceSans.Where(s => !string.IsNullOrWhiteSpace(s.Value)).Select(s => s.Type));
    }

    private string MissingRequiredSanTypesDisplay() =>
        string.Join(", ", MissingRequiredSanTypes().Select(IssuanceValidator.SanTypeDisplayName));

    /// <summary>
    /// Error for a malformed SAN value (e.g. a port in a DNS SAN), or null when all are valid.
    /// </summary>
    private string? InvalidSanError() =>
        IssuanceService.Validator.ValidateSanValues(
            issuanceSans
                .Where(s => !string.IsNullOrWhiteSpace(s.Value))
                .Select(s => new SanEntry(s.Type, s.Value)));

    private void RemoveSanEntry(IssuanceSanEntry entry)
    {
        issuanceSans.Remove(entry);
    }

    private async Task IssueCertificateAsync()
    {
        if (isIssuing) return;
        if (selectedProfile == null || string.IsNullOrWhiteSpace(issuanceSubjectDn)) return;

        isIssuing = true;
        StateHasChanged();

        try
        {
            // A certificate signed by a CA carries every address its profile includes; the issuance core refuses otherwise.
            if (missingCaAddress != null)
            {
                ToastService.ShowCopyableError(missingCaAddress);
                return;
            }

            // The new CA's own addresses, when the operator changed them from the default layout.
            List<CaAddressEntry>? chosenCaAddresses = null;
            if (SelectedProfileMakesCa && newCaAddressesEdited)
            {
                var (checkedAddresses, addressError) = CaAddresses.Check(newCaAddresses
                    .Where(a => !string.IsNullOrWhiteSpace(a.Url))
                    .OrderBy(a => a.Kind)
                    .Select(a => new CaAddressEntry(a.Kind, a.Url, true)));
                if (checkedAddresses == null)
                {
                    ToastService.ShowCopyableError(addressError!);
                    return;
                }
                chosenCaAddresses = checkedAddresses;
            }

            // Ensure the issuing CA's cert and CRL are published before validating URLs
            if (issuingCaIdForIssuance.HasValue)
            {
                await EnsureIssuerPublishedAsync(issuingCaIdForIssuance.Value);
            }

            var cdpUrls = derivedCdpUrls;
            var aiaUrls = derivedAiaUrls;

            var warnings = new List<string>();

            // Validate that provided CDP and AIA URLs resolve
            var unreachableUrls = await ValidateEndpointUrlsAsync(cdpUrls, aiaUrls);
            foreach (var u in unreachableUrls)
                warnings.Add($"{u.Url}: {u.Error}");

            if (warnings.Count > 0)
            {
                var warningList = string.Join("\n", warnings.Select(w => $"  \u2022 {w}"));
                var dialogResult = await DialogService.ShowConfirmationAsync(
                    $"The following issue(s) were detected:\n\n{warningList}\n\nCertificates issued without valid CDP/AIA endpoints may cause chain validation failures. Continue anyway?",
                    "Endpoint Warnings", "Issue Anyway", "Cancel");
                if (dialogResult.Cancelled)
                {
                    return;
                }
            }

            var request = new CertificateIssuanceRequest
            {
                IssuingCaCertificateId = issuingCaIdForIssuance,
                ProfileId = selectedProfile.Id,
                KeyAlgorithm = issuanceKeyAlgorithm,
                TrustDomainId = TrustDomainId,
                SubjectDn = issuanceSubjectDn,
                CertificateName = issuanceCertName,
                SubjectAltNames = issuanceSans
                    .Where(s => !string.IsNullOrWhiteSpace(s.Value))
                    .Select(s => new SanEntry(s.Type, s.Value))
                    .ToList(),
                NewCaAddresses = chosenCaAddresses,
                NotBefore = issuanceNotBeforeNullable.HasValue ? new DateTimeOffset(issuanceNotBeforeNullable.Value, TimeSpan.Zero) : null,
                NotAfter = issuanceNotAfterNullable.HasValue ? new DateTimeOffset(issuanceNotAfterNullable.Value, TimeSpan.Zero) : null,
                PfxPassword = issuancePfxPassword,
                SigningProviderOverride = issuanceKeyStorage,
                RenewalOfCertificateId = renewalOfCertificateId,
            };

            var result = await IssuanceService.IssueCertificateAsync(request);

            if (result.Success)
            {
                // Generate initial CRL for newly issued CA certificates
                if (result.EntityType == "CaCertificate" && result.EntityId.HasValue)
                {
                    var crlResult = await CrlGenService.GenerateCrlAsync(result.EntityId.Value);
                    if (!crlResult.IsSuccess)
                        ToastService.ShowWarning($"Initial CRL generation failed: {crlResult.Error}");
                }

                // Save or clear PFX password in session cache based on user preference
                if (issuanceKeyStorage == "local")
                {
                    var cacheKey = PasswordCacheKey(issuingCaIdForIssuance);
                    if (rememberIssuancePassword && !string.IsNullOrEmpty(issuancePfxPassword))
                        PasswordCache.Save(cacheKey, issuancePfxPassword);
                    else
                        PasswordCache.Clear(cacheKey);
                }

                issuanceDialogHidden = true;
                ToastService.ShowCopyableSuccess($"Certificate issued: {result.Thumbprint}");
                ReportIssuanceWarnings(result.Warnings);
                ReportTefcaConformance(result.ConformanceResults);
                await LoadTrustDomainTreeAsync(TrustDomainId);
            }
            else
            {
                ToastService.ShowCopyableError(result.Error ?? "Unknown error");
            }
        }
        catch (Exception ex)
        {
            ToastService.ShowCopyableError($"Issuance failed: {ex.Message}");
        }
        finally
        {
            isIssuing = false;
            StateHasChanged();
        }
    }

    /// <summary>
    /// Shows warnings about a certificate that was issued anyway, such as a post-quantum certificate under a classical
    /// CA. They stay on screen longer than a success message, and the text can be copied.
    /// </summary>
    private void ReportIssuanceWarnings(IReadOnlyList<string> warnings)
    {
        foreach (var warning in warnings)
            ToastService.ShowCopyableWarning(warning, timeoutMs: 30000);
    }

    private Task<List<(string Url, string Error)>> ValidateEndpointUrlsAsync(List<string> cdpUrls, List<string> aiaUrls)
    {
        // Only validate URL format (must be absolute http/https). Reachability is not checked —
        // these URLs are consumed by clients at runtime, not by Sigyll's host, so resolvability
        // from Sigyll's network is irrelevant and the HEAD probe just slows things down.
        var invalid = new List<(string Url, string Error)>();
        foreach (var url in cdpUrls.Concat(aiaUrls))
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var absolute) ||
                (absolute.Scheme != Uri.UriSchemeHttp && absolute.Scheme != Uri.UriSchemeHttps))
            {
                invalid.Add((url, "Not an absolute http(s) URL"));
            }
        }
        return Task.FromResult(invalid);
    }

    /// <summary>
    /// A renew or re-key starts with the key storage the certificate already uses, so a key held in Vault or on an
    /// HSM is not replaced by a local one unless the operator chooses that.
    /// </summary>
    private void KeepKeyStorageOf(CertificateChainNodeViewModel node)
    {
        if (node.KeyStorage is { } storage && availableKeyStorageProviders.Contains(storage))
            issuanceKeyStorage = storage;
    }

    private async Task ShowSimilarDialog()
    {
        if (selectedNode == null || selectedCert == null) return;

        renewalOriginalCdpUrls = ExtractExtensionUrls(selectedCert, "2.5.29.31");
        renewalOriginalAiaUrls = ExtractExtensionUrls(selectedCert, "1.3.6.1.5.5.7.1.1");
        urlChangeWarnings.Clear();

        renewalSubjectDn = selectedCert.Subject;
        renewalSans.Clear();
        foreach (var san in subjectAltNames)
        {
            var trimmed = san.Trim();
            if (TryParseSan(trimmed, "URL=", SanType.Uri, out var entry) ||
                TryParseSan(trimmed, "URI:", SanType.Uri, out entry) ||
                TryParseSan(trimmed, "Uri:", SanType.Uri, out entry) ||
                TryParseSan(trimmed, "DNS Name=", SanType.Dns, out entry) ||
                TryParseSan(trimmed, "DNS:", SanType.Dns, out entry) ||
                TryParseSan(trimmed, "Dns:", SanType.Dns, out entry) ||
                TryParseSan(trimmed, "RFC822 Name=", SanType.Email, out entry) ||
                TryParseSan(trimmed, "email:", SanType.Email, out entry) ||
                TryParseSan(trimmed, "Email:", SanType.Email, out entry) ||
                TryParseSan(trimmed, "IP Address=", SanType.IpAddress, out entry) ||
                TryParseSan(trimmed, "IP:", SanType.IpAddress, out entry) ||
                TryParseSan(trimmed, "IpAddress:", SanType.IpAddress, out entry) ||
                TryParseSan(trimmed, "Npi:", SanType.Npi, out entry))
            {
                renewalSans.Add(entry);
            }
        }

        int? issuingCaId = null;
        string? issuingCaName = null;

        await using var db = await DbFactory.CreateDbContextAsync();

        if (selectedNode.CertificateRole == "EndEntity")
        {
            var issued = await db.IssuedCertificates
                .Include(i => i.IssuingCaCertificate)
                .FirstOrDefaultAsync(i => i.Thumbprint == selectedNode.Thumbprint);
            if (issued != null)
            {
                issuingCaId = issued.IssuingCaCertificateId;
                issuingCaName = issued.IssuingCaCertificate.Name;
            }
        }
        else if (selectedNode.CertificateRole == "IntermediateCA")
        {
            var ca = await db.CaCertificates
                .Include(c => c.Parent)
                .FirstOrDefaultAsync(c => c.Thumbprint == selectedNode.Thumbprint);
            if (ca?.Parent != null)
            {
                issuingCaId = ca.ParentId;
                issuingCaName = ca.Parent.Name;
            }
        }
        else if (selectedNode.CertificateRole == "RootCA")
        {
            issuingCaId = null;
            issuingCaName = null;
        }

        isRenewMode = true;
        await ShowIssuanceDialog(issuingCaId, issuingCaName);
        KeepKeyStorageOf(selectedNode);
        isRenewMode = true;
        renewalSeedPending = true;

        await PreselectRenewalProfileAsync(db);

        OnProfileSelected(selectedProfile);
        if (selectedProfile != null)
            await EnsureProfileSanListsLoadedAsync(selectedProfile);

        issuanceCertName = selectedNode.Name;

        isRenewMode = false;
    }

    /// <summary>
    /// Pre-selects the profile for a renew/similar flow. The certificate's stored ProfileId
    /// is authoritative when it still exists — this is what distinguishes a client from a
    /// server end-entity profile. Without one (older or imported certs), fall back to a
    /// profile compatible with the cert's role, using the serverAuth EKU to prefer server
    /// over client for end-entities.
    /// </summary>
    private async Task PreselectRenewalProfileAsync(SigyllDbContext db)
    {
        if (selectedNode == null) return;

        if (selectedNode.CertificateRole == "EndEntity")
        {
            var issued = await db.IssuedCertificates.FindAsync(selectedNode.Id);
            if (issued?.ProfileId != null)
            {
                var stored = availableProfiles.FirstOrDefault(t => t.Id == issued.ProfileId);
                if (stored != null)
                {
                    selectedProfile = stored;
                    return;
                }
            }
        }

        bool Compatible(CertificateType t) => selectedNode.CertificateRole switch
        {
            "RootCA" => t == CertificateType.RootCa,
            "IntermediateCA" => t == CertificateType.IntermediateCa,
            _ => t is CertificateType.EndEntityClient or CertificateType.EndEntityServer
        };

        // A re-key keeps the key algorithm: an ML-DSA root must not fall back to the first (RSA) root profile.
        var keyAlgorithm = selectedNode.EntityType == "CaCertificate"
            ? (await db.CaCertificates.FindAsync(selectedNode.Id))?.KeyAlgorithm
            : (await db.IssuedCertificates.FindAsync(selectedNode.Id))?.KeyAlgorithm;
        bool SameAlgorithm(CertificateProfile t) =>
            keyAlgorithm == null || string.Equals(t.KeyAlgorithm, keyAlgorithm, StringComparison.OrdinalIgnoreCase);

        if (selectedProfile != null && Compatible(selectedProfile.CertificateType) && SameAlgorithm(selectedProfile))
            return;

        var hasServerAuthEku = selectedCert?.Extensions
            .OfType<X509EnhancedKeyUsageExtension>()
            .SelectMany(e => e.EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>())
            .Any(o => o.Value == "1.3.6.1.5.5.7.3.1") == true;
        var preferredEndEntityType = hasServerAuthEku
            ? CertificateType.EndEntityServer
            : CertificateType.EndEntityClient;

        selectedProfile =
            availableProfiles.FirstOrDefault(t => Compatible(t.CertificateType) && SameAlgorithm(t)
                && (selectedNode.CertificateRole != "EndEntity" || t.CertificateType == preferredEndEntityType))
            ?? availableProfiles.FirstOrDefault(t => Compatible(t.CertificateType) && SameAlgorithm(t))
            ?? availableProfiles.FirstOrDefault(t => Compatible(t.CertificateType))
            ?? availableProfiles.FirstOrDefault();
    }

    /// <summary>
    /// Narrows the profile list for a renew or re-key to profiles that issue the same kind of certificate as
    /// <paramref name="cert"/>, keeping the preselected profile when it qualifies. When none qualifies the list is
    /// left alone and a warning is shown, since the server still refuses any change to the subject or SANs.
    /// </summary>
    private void RestrictToRenewalProfiles(X509Certificate2? cert)
    {
        if (cert == null) return;

        var sans = renewalSans.Select(s => new SanEntry(s.Type, s.Value)).ToList();
        var compatible = availableProfiles.Where(p => RenewalIdentity.IsCompatibleProfile(p, cert, sans, optionalSanTypes)).ToList();
        noCompatibleRenewalProfile = compatible.Count == 0;
        if (noCompatibleRenewalProfile) return;

        availableProfiles = compatible;
        if (selectedProfile == null || !compatible.Contains(selectedProfile))
            selectedProfile = compatible[0];
    }

    private static List<string> ExtractExtensionUrls(X509Certificate2? cert, string oid)
    {
        var urls = new List<string>();
        if (cert == null) return urls;

        var ext = cert.Extensions[oid];
        if (ext == null) return urls;

        var data = ext.RawData;
        for (int i = 0; i < data.Length - 2; i++)
        {
            if (data[i] == 0x86)
            {
                var len = data[i + 1];
                if (i + 2 + len <= data.Length)
                {
                    urls.Add(System.Text.Encoding.ASCII.GetString(data, i + 2, len));
                    i += 1 + len;
                }
            }
        }

        return urls;
    }

    private async Task ShowRenewDialog()
    {
        if (selectedNode == null || selectedCert == null) return;

        // A Direct pair is re-keyed as a unit (see ShowDirectPairRekeyDialogAsync).
        if (selectedNode.CertificateRole == "EndEntity"
            && await DirectPairService.FindPairAsync(selectedNode.Id) is { } pair)
        {
            await ShowDirectPairRekeyDialogAsync(pair);
            return;
        }

        renewalOriginalCdpUrls = ExtractExtensionUrls(selectedCert, "2.5.29.31");
        renewalOriginalAiaUrls = ExtractExtensionUrls(selectedCert, "1.3.6.1.5.5.7.1.1");
        urlChangeWarnings.Clear();

        renewalSubjectDn = selectedCert.Subject;
        renewalSans.Clear();
        foreach (var san in subjectAltNames)
        {
            var trimmed = san.Trim();
            if (TryParseSan(trimmed, "URL=", SanType.Uri, out var entry) ||
                TryParseSan(trimmed, "URI:", SanType.Uri, out entry) ||
                TryParseSan(trimmed, "Uri:", SanType.Uri, out entry) ||
                TryParseSan(trimmed, "DNS Name=", SanType.Dns, out entry) ||
                TryParseSan(trimmed, "DNS:", SanType.Dns, out entry) ||
                TryParseSan(trimmed, "Dns:", SanType.Dns, out entry) ||
                TryParseSan(trimmed, "RFC822 Name=", SanType.Email, out entry) ||
                TryParseSan(trimmed, "email:", SanType.Email, out entry) ||
                TryParseSan(trimmed, "Email:", SanType.Email, out entry) ||
                TryParseSan(trimmed, "IP Address=", SanType.IpAddress, out entry) ||
                TryParseSan(trimmed, "IP:", SanType.IpAddress, out entry) ||
                TryParseSan(trimmed, "IpAddress:", SanType.IpAddress, out entry) ||
                TryParseSan(trimmed, "Npi:", SanType.Npi, out entry))
            {
                renewalSans.Add(entry);
            }
        }

        // Determine the issuing CA
        int? issuingCaId = null;
        string? issuingCaName = null;

        await using var db = await DbFactory.CreateDbContextAsync();

        if (selectedNode.CertificateRole == "EndEntity")
        {
            var issued = await db.IssuedCertificates
                .Include(i => i.IssuingCaCertificate)
                .FirstOrDefaultAsync(i => i.Thumbprint == selectedNode.Thumbprint);
            if (issued != null)
            {
                issuingCaId = issued.IssuingCaCertificateId;
                issuingCaName = issued.IssuingCaCertificate.Name;
            }
        }
        else if (selectedNode.CertificateRole == "IntermediateCA")
        {
            var ca = await db.CaCertificates
                .Include(c => c.Parent)
                .FirstOrDefaultAsync(c => c.Thumbprint == selectedNode.Thumbprint);
            if (ca?.Parent != null)
            {
                issuingCaId = ca.ParentId;
                issuingCaName = ca.Parent.Name;
            }
        }
        else if (selectedNode.CertificateRole == "RootCA")
        {
            issuingCaId = null;
            issuingCaName = null;
        }

        // Set renewal mode BEFORE opening the dialog so OnProfileSelected preserves SANs
        isRenewMode = true;
        await ShowIssuanceDialog(issuingCaId, issuingCaName);
        KeepKeyStorageOf(selectedNode);
        isRenewMode = true; // ShowIssuanceDialog resets it — restore
        renewalSeedPending = true;
        renewalOfCertificateId = selectedNode.Id; // record lineage: new cert renews this one

        await PreselectRenewalProfileAsync(db);
        RestrictToRenewalProfiles(selectedCert);

        // Always call OnProfileSelected with isRenewMode=true to restore subject/SANs
        OnProfileSelected(selectedProfile);
        if (selectedProfile != null)
            await EnsureProfileSanListsLoadedAsync(selectedProfile);

        issuanceCertName = await NextRenewalNameAsync(db, selectedNode.Name);
    }

    /// <summary>
    /// Proposes a versioned name for a renewed certificate: "api" → "api (2)" → "api (3)".
    /// The number comes from the predecessor's stored Version, floored by a scan of existing
    /// names in the trust domain so legacy families (pre-Version rows, " (renewed)" suffixes)
    /// don't collide.
    /// </summary>
    private async Task<string> NextRenewalNameAsync(SigyllDbContext db, string currentName, int? predecessorVersionOverride = null)
    {
        var predecessorVersion = predecessorVersionOverride ?? 1;
        if (predecessorVersionOverride == null && selectedNode != null)
        {
            predecessorVersion = selectedNode.EntityType == "CaCertificate"
                ? (await db.CaCertificates.FindAsync(selectedNode.Id))?.Version ?? 1
                : (await db.IssuedCertificates.FindAsync(selectedNode.Id))?.Version ?? 1;
        }

        var baseName = currentName.Trim();
        while (System.Text.RegularExpressions.Regex.Match(baseName, @"^(.*) \((?:renewed|\d+)\)$")
                   is { Success: true } m)
        {
            baseName = m.Groups[1].Value.TrimEnd();
        }

        var issuedNames = await db.IssuedCertificates
            .Where(i => i.IssuingCaCertificate.TrustDomainId == TrustDomainId && i.Name.StartsWith(baseName))
            .Select(i => i.Name)
            .ToListAsync();
        var caNames = await db.CaCertificates
            .Where(c => c.TrustDomainId == TrustDomainId && c.Name.StartsWith(baseName))
            .Select(c => c.Name)
            .ToListAsync();

        var highest = predecessorVersion;
        var suffixPattern = $@"^{System.Text.RegularExpressions.Regex.Escape(baseName)} \((\d+)\)$";
        foreach (var name in issuedNames.Concat(caNames))
        {
            var match = System.Text.RegularExpressions.Regex.Match(name.Trim(), suffixPattern);
            if (match.Success && int.TryParse(match.Groups[1].Value, out var n))
                highest = Math.Max(highest, n);
        }

        return $"{baseName} ({highest + 1})";
    }

    // --- Re-sign Methods ---

    private async Task ShowResignDialog()
    {
        if (selectedNode == null || selectedCert == null) return;

        // Load parent CA's NotAfter for clamping
        await using var db = await DbFactory.CreateDbContextAsync();
        DateTime? parentNotAfter = null;
        var caEntity = await db.CaCertificates.FindAsync(selectedNode.Id);
        if (caEntity?.ParentId != null)
        {
            var parent = await db.CaCertificates.FindAsync(caEntity.ParentId);
            parentNotAfter = parent?.NotAfter;
        }

        resignNotBefore = DateTime.UtcNow;
        // Default to the same duration as the original cert
        var originalDuration = selectedCert.NotAfter - selectedCert.NotBefore;
        var desiredNotAfter = DateTime.UtcNow.Add(originalDuration);

        // Clamp to parent's NotAfter if applicable
        if (parentNotAfter.HasValue && desiredNotAfter > parentNotAfter.Value)
            desiredNotAfter = parentNotAfter.Value;

        resignNotAfter = desiredNotAfter;
        resignPfxPassword = string.Empty;
        isResigning = false;
        resignDialogHidden = false;
    }

    private async Task ResignCertificateAsync()
    {
        if (selectedNode == null) return;

        isResigning = true;
        StateHasChanged();

        try
        {
            var request = new CertificateResignRequest
            {
                ExistingCertificateId = selectedNode.Id,
                EntityType = selectedNode.EntityType,
                NotBefore = resignNotBefore.HasValue ? new DateTimeOffset(resignNotBefore.Value, TimeSpan.Zero) : null,
                NotAfter = resignNotAfter.HasValue ? new DateTimeOffset(resignNotAfter.Value, TimeSpan.Zero) : null,
                PfxPassword = resignPfxPassword,
            };

            var result = await IssuanceService.ResignCertificateAsync(request);

            if (result.Success)
            {
                resignDialogHidden = true;
                ToastService.ShowCopyableSuccess($"Certificate re-signed (same key): {result.Thumbprint}");
                ReportIssuanceWarnings(result.Warnings);
                await LoadTrustDomainTreeAsync(TrustDomainId);
            }
            else
            {
                ToastService.ShowCopyableError(result.Error ?? "Unknown error");
            }
        }
        catch (Exception ex)
        {
            ToastService.ShowCopyableError($"Re-sign failed: {ex.Message}");
        }
        finally
        {
            isResigning = false;
            StateHasChanged();
        }
    }

    // --- Create CSR Methods ---

    /// <summary>
    /// Opens the CSR dialog for the selected certificate. The form itself is the shared
    /// <see cref="CsrBuilder"/> component, which seeds subject/SANs from the certificate.
    /// </summary>
    private void ShowCsrDialog()
    {
        if (selectedNode == null || selectedCert == null) return;
        csrDialogHidden = false;
    }

    /// <summary>Callback for <see cref="CsrBuilder"/>: generate against the stored certificate.</summary>
    private Task<CsrGenerationResult> GenerateCsrForSelectedAsync(CsrGenerationRequest request)
    {
        if (selectedNode == null)
            return Task.FromResult(CsrGenerationResult.Failure("No certificate selected."));

        request.CertificateId = selectedNode.Id;
        request.EntityType = selectedNode.EntityType;
        return CsrGenService.GenerateCsrAsync(request);
    }

    private void CloseCsrDialog() => csrDialogHidden = true;

    private static bool TryParseSan(string value, string prefix, SanType type, out IssuanceSanEntry entry)
    {
        if (value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            entry = new IssuanceSanEntry { Type = type, Value = value[prefix.Length..].Trim() };
            return true;
        }
        entry = null!;
        return false;
    }



    private static string? ExtractCrlAki(byte[] crlBytes)
    {
        try
        {
            var crlParser = new Org.BouncyCastle.X509.X509CrlParser();
            var crl = crlParser.ReadCrl(crlBytes);
            var akiOctets = crl.GetExtensionValue(Org.BouncyCastle.Asn1.X509.X509Extensions.AuthorityKeyIdentifier);
            if (akiOctets == null) return null;

            var aki = Org.BouncyCastle.Asn1.X509.AuthorityKeyIdentifier.GetInstance(
                Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(akiOctets.GetOctets()));
            var keyId = aki.KeyIdentifier?.GetOctets();
            return keyId != null ? Convert.ToHexString(keyId) : null;
        }
        catch
        {
            return null;
        }
    }

    // A profile's name and its type, without saying the type twice: "Root CA (ML-DSA-87)" already names it.
    internal static string ProfileOptionText(CertificateProfile profile)
    {
        var type = GetCertTypeLabel(profile.CertificateType);
        return profile.Name.Contains(type, StringComparison.OrdinalIgnoreCase) ? profile.Name : $"{profile.Name} ({type})";
    }

    private static string GetCertTypeLabel(CertificateType ct) => ct switch
    {
        CertificateType.RootCa => "Root CA",
        CertificateType.IntermediateCa => "Intermediate CA",
        CertificateType.EndEntityClient => "Client",
        CertificateType.EndEntityServer => "Server",
        _ => ct.ToString()
    };

    public class TrustDomainOption
    {
        public int Id { get; set; }
        public string Name { get; set; } = string.Empty;
        public List<BaseUrlViewModel> BaseUrls { get; set; } = new();
    }

    public class CaSelectOption
    {
        public int Id { get; set; }
        public string Name { get; set; } = string.Empty;
        public string Subject { get; set; } = string.Empty;
        public bool IsRoot { get; set; }
        public string DisplayName => IsRoot ? $"[Root] {Name}" : $"[Intermediate] {Name}";
    }

    public class IssuanceSanEntry
    {
        public SanType Type { get; set; } = SanType.Uri;
        public string Value { get; set; } = string.Empty;
    }

    /// <summary>One address of a CA about to be created, as the operator types it.</summary>
    public class NewCaAddressEntry
    {
        public CaAddressKind Kind { get; set; }
        public string Url { get; set; } = string.Empty;

        public string KindValue
        {
            get => Kind.ToString();
            set => Kind = Enum.Parse<CaAddressKind>(value);
        }
    }

    public class SanListPickerItem
    {
        public SanType Type { get; set; }
        public string Value { get; set; } = string.Empty;
        public bool Selected { get; set; }
    }

    private async Task ShowRevokeDialog()
    {
        if (selectedNode == null) return;
        selectedRevokeReason = revokeReasonOptions[0];
        isRevoking = false;
        revokeImpacts = selectedNode.EntityType == "CaCertificate"
            ? await ManagementService.GetCaRevokeImpactAsync(selectedNode.Id)
            : null;
        revokeDialogHidden = false;
    }

    private async Task RevokeCertificateAsync()
    {
        if (selectedNode == null) return;

        isRevoking = true;
        StateHasChanged();

        try
        {
            var revokeResult = await ManagementService.RevokeAsync(
                selectedNode.Id, selectedNode.EntityType, selectedRevokeReason.Code);

            revokeDialogHidden = true;

            if (revokeResult.Success)
            {
                if (revokeResult.CrlNumber.HasValue)
                {
                    ToastService.ShowCopyableSuccess(
                        $"Certificate '{selectedNode.Name}' revoked (reason: {selectedRevokeReason.Label}). CRL #{revokeResult.CrlNumber} generated with {revokeResult.RevokedCount} revocation(s).");
                }
                else
                {
                    ToastService.ShowCopyableSuccess(
                        $"Certificate '{selectedNode.Name}' revoked (reason: {selectedRevokeReason.Label}).");
                }

                if (!string.IsNullOrEmpty(revokeResult.Error))
                    ToastService.ShowCopyableError(revokeResult.Error);
            }
            else
            {
                ToastService.ShowCopyableError(revokeResult.Error ?? "Revocation failed.");
            }

            await LoadTrustDomainTreeAsync(TrustDomainId);
        }
        catch (Exception ex)
        {
            ToastService.ShowCopyableError($"Revocation failed: {ex.Message}");
        }
        finally
        {
            isRevoking = false;
            StateHasChanged();
        }
    }

    public record RevokeReasonOption(int Code, string Label);

    public record TreeStatusFilterOption(string Label, CertificateStatus? Value, string? RoleOnly = null);

    private string IdentitySummary()
    {
        if (string.IsNullOrWhiteSpace(issuanceSubjectDn)) return "(empty)";
        var cn = ExtractCommonName(issuanceSubjectDn);
        return string.IsNullOrEmpty(cn) ? "(empty)" : cn;
    }

    private string ExtensionsSummary()
    {
        var parts = new List<string>();
        if (selectedProfile?.IncludeCdp == true)
            parts.Add($"{derivedCdpUrls.Count} CDP");
        if (selectedProfile?.IncludeAia == true)
            parts.Add($"{derivedAiaUrls.Count} AIA");
        parts.Add($"{issuanceSans.Count(s => !string.IsNullOrWhiteSpace(s.Value))} SAN");
        return string.Join(" · ", parts);
    }

    private string KeyStorageSummary() => issuanceKeyStorage switch
    {
        "vault-transit" => "Vault Transit",
        "gcp-kms" => "GCP Cloud KMS",
        "pkcs11" => "PKCS #11 token",
        _ => "Local (PFX)"
    };

    private static string ExtractCommonName(string subjectDn)
    {
        var match = System.Text.RegularExpressions.Regex.Match(
            subjectDn, @"CN\s*=\s*([^,]+)", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        return match.Success ? match.Groups[1].Value.Trim() : subjectDn.Trim();
    }

    // --- What a CA has issued (the table in its details) ---

    private const int ShownCrls = 2;
    private int issuedForCaId;
    private string issuedSearch = string.Empty;
    private string issuedStatus = "all";
    private string issuedSort = "name";
    private bool issuedSortDescending;

    private sealed record IssuedStatusChoice(
        string Key, string Label, string Tone, bool Always, Func<CertificateChainNodeViewModel, bool> Matches)
    {
        public int Count(IEnumerable<CertificateChainNodeViewModel> certs) => certs.Count(Matches);
    }

    // A certificate left to expire on purpose counts as valid here, as it does in the tree's counts.
    private static readonly IssuedStatusChoice[] IssuedStatusChoices =
    [
        new("all", "All", "", true, _ => true),
        new("expiring", "Expiring", "warn", false, c => c.Status == CertificateStatus.Expiring && !c.LeftToExpire),
        new("expired", "Expired", "bad", false, c => c.Status == CertificateStatus.Expired),
        new("revoked", "Revoked", "bad", false, c => c.Status == CertificateStatus.Revoked),
    ];

    /// <summary>Text in the table's search box: what is wanted is a certificate, so the CA's own details step aside.</summary>
    private bool IssuedSearching => !string.IsNullOrWhiteSpace(issuedSearch);

    /// <summary>What the tree's filter matches, itself and not what holds it, with the CA each is under.</summary>
    private List<(CertificateChainNodeViewModel Node, CertificateChainNodeViewModel? Under)> FilterHits()
    {
        var hits = new List<(CertificateChainNodeViewModel, CertificateChainNodeViewModel?)>();
        foreach (var root in treeNodes)
            Collect(root, null);
        return hits
            .OrderBy(h => h.Item1.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(h => h.Item1.NotAfter)
            .ToList();

        void Collect(CertificateChainNodeViewModel node, CertificateChainNodeViewModel? under)
        {
            if (MatchesFilter(node))
                hits.Add((node, under));
            foreach (var child in node.Children)
                Collect(child, node);
        }
    }

    private static string HitKind(CertificateChainNodeViewModel node) => node.CertificateRole switch
    {
        "RootCA" => "Root CA",
        "IntermediateCA" => "CA",
        "CRL" => "CRL",
        _ => "Certificate"
    };

    private static bool IsCaNode(CertificateChainNodeViewModel node) =>
        node.CertificateRole is "RootCA" or "IntermediateCA";

    private List<CertificateChainNodeViewModel> IssuedRows(List<CertificateChainNodeViewModel> all)
    {
        var choice = IssuedStatusChoices.FirstOrDefault(c => c.Key == issuedStatus) ?? IssuedStatusChoices[0];
        // A status no certificate here has any more (the last expired one was deleted) shows everything.
        if (!choice.Always && choice.Count(all) == 0)
            choice = IssuedStatusChoices[0];

        IEnumerable<CertificateChainNodeViewModel> rows = all.Where(choice.Matches);
        var text = issuedSearch?.Trim();
        if (!string.IsNullOrEmpty(text))
        {
            rows = rows.Where(c =>
                c.Name.Contains(text, StringComparison.OrdinalIgnoreCase)
                || c.Subject.Contains(text, StringComparison.OrdinalIgnoreCase)
                || c.Thumbprint.Contains(text, StringComparison.OrdinalIgnoreCase)
                || (c.ProfileName?.Contains(text, StringComparison.OrdinalIgnoreCase) ?? false));
        }

        rows = issuedSort switch
        {
            "expires" => rows.OrderBy(c => c.NotAfter).ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase),
            // Those with no profile on record come last.
            "profile" => rows.OrderBy(c => c.ProfileName == null).ThenBy(c => c.ProfileName, StringComparer.OrdinalIgnoreCase)
                .ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase),
            _ => rows.OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase).ThenBy(c => c.NotAfter),
        };
        var list = rows.ToList();
        if (issuedSortDescending)
            list.Reverse();
        return list;
    }

    private void SortIssuedBy(string column)
    {
        if (issuedSort == column)
        {
            issuedSortDescending = !issuedSortDescending;
        }
        else
        {
            issuedSort = column;
            issuedSortDescending = false;
        }
    }

    private string SortState(string column) =>
        issuedSort != column ? "none" : issuedSortDescending ? "descending" : "ascending";

    /// <summary>The CAs above a node, from the root down to the one that holds it.</summary>
    private List<CertificateChainNodeViewModel> AncestorsOf(CertificateChainNodeViewModel node)
    {
        var path = new List<CertificateChainNodeViewModel>();
        foreach (var root in treeNodes)
        {
            if (FindPath(root, node, path))
                break;
        }
        return path;

        static bool FindPath(CertificateChainNodeViewModel from, CertificateChainNodeViewModel target,
            List<CertificateChainNodeViewModel> path)
        {
            if (ReferenceEquals(from, target))
                return true;
            path.Add(from);
            foreach (var child in from.Children)
            {
                if (FindPath(child, target, path))
                    return true;
            }
            path.RemoveAt(path.Count - 1);
            return false;
        }
    }

    private IEnumerable<CertificateChainNodeViewModel> VisibleRoots() =>
        treeNodes.Where(IsNodeVisible);

    private bool IsNodeVisible(CertificateChainNodeViewModel node) =>
        !IsTreeFilterActive || visibleNodes.Contains(node);

    private async Task OnTreeFilterChanged()
    {
        RecomputeVisibleNodes();
        treeVersion++;
        await SaveTreeFilterAsync();
    }

    private async Task OnTreeStatusFilterChanged(TreeStatusFilterOption? option)
    {
        selectedTreeStatusFilter = option ?? treeStatusFilterOptions[0];
        RecomputeVisibleNodes();
        treeVersion++;
        await SaveTreeFilterAsync();
    }

    private async Task ClearTreeFilter()
    {
        treeFilterText = string.Empty;
        selectedTreeStatusFilter = treeStatusFilterOptions[0];
        RecomputeVisibleNodes();
        treeVersion++;
        await SaveTreeFilterAsync();
    }

    private void RecomputeVisibleNodes()
    {
        visibleNodes = new HashSet<CertificateChainNodeViewModel>();
        totalNodeCount = 0;
        visibleNodeCount = 0;

        foreach (var root in treeNodes)
            ComputeVisibility(root);
    }

    private bool ComputeVisibility(CertificateChainNodeViewModel node)
    {
        var crlFocus = selectedTreeStatusFilter.RoleOnly == "CRL";
        var nodeCountsTowardTotal = crlFocus
            ? node.CertificateRole == "CRL"
            : node.CertificateRole != "CRL";
        if (nodeCountsTowardTotal)
            totalNodeCount++;

        var selfMatches = MatchesFilter(node);
        var anyChildMatches = false;
        foreach (var child in node.Children)
        {
            if (ComputeVisibility(child))
                anyChildMatches = true;
        }

        var visible = selfMatches || anyChildMatches;
        if (visible)
        {
            visibleNodes.Add(node);
            if (selfMatches && nodeCountsTowardTotal)
                visibleNodeCount++;
        }
        return visible;
    }

    private bool MatchesFilter(CertificateChainNodeViewModel node)
    {
        // Role-only filter (e.g. "CRLs only"): match only nodes of that role.
        // Parents become visible via child-matches in ComputeVisibility.
        if (selectedTreeStatusFilter.RoleOnly != null)
        {
            if (node.CertificateRole != selectedTreeStatusFilter.RoleOnly) return false;
        }
        else if (selectedTreeStatusFilter.Value != null)
        {
            // Status filter: only applies to non-CRL nodes
            if (node.CertificateRole == "CRL") return false;
            if (node.Status != selectedTreeStatusFilter.Value) return false;
        }

        if (!string.IsNullOrWhiteSpace(treeFilterText))
        {
            var needle = treeFilterText.Trim();
            return node.Name.Contains(needle, StringComparison.OrdinalIgnoreCase)
                || node.Subject.Contains(needle, StringComparison.OrdinalIgnoreCase)
                || node.Thumbprint.StartsWith(needle, StringComparison.OrdinalIgnoreCase)
                || (node.ProfileName?.Contains(needle, StringComparison.OrdinalIgnoreCase) ?? false);
        }

        return true;
    }

    public void Dispose()
    {
        TimeDisplay.OnChanged -= StateHasChanged;
        dotNetRef?.Dispose();
    }
}
