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
using Microsoft.EntityFrameworkCore;
using Microsoft.FluentUI.AspNetCore.Components;
using Sigyll.UI.Components.Shared;
using Sigyll.UI.Services;
using Sigyll.Common.Data;
using Sigyll.Did.Services;
using Sigyll.Did.ViewModels;
using Sigyll.UI.Security;

namespace Sigyll.UI.Components.Pages;

public partial class Dids : IDisposable
{
    [Inject] private Services.TimeDisplayService TimeDisplay { get; set; } = null!;
    [Inject] private DidIssuanceService IssuanceService { get; set; } = null!;
    [Inject] private DidTemplateService TemplateService { get; set; } = null!;
    [Inject] private IDbContextFactory<SigyllDbContext> DbFactory { get; set; } = null!;
    [Inject] private IDialogService DialogService { get; set; } = null!;
    [Inject] private IToastService ToastService { get; set; } = null!;
    [Inject] private OperatorAccess Access { get; set; } = null!;

    private List<DidDocumentViewModel> dids = new();

    // The filter above the list: words typed, and one value of each choice ("" is every row).
    private string filterText = string.Empty;
    private string filterTrustDomain = string.Empty;
    private string filterMethod = string.Empty;
    private string filterStatus = string.Empty;

    private const string StatusActive = "Active";
    private const string StatusDeactivated = "Deactivated";
    private static readonly string[] StatusChoices = [StatusActive, StatusDeactivated];

    private IReadOnlyList<string> TrustDomainChoices =>
        [.. dids.Select(d => d.TrustDomainName).Distinct().OrderBy(n => n, StringComparer.OrdinalIgnoreCase)];

    private IReadOnlyList<string> MethodChoices =>
        [.. dids.Select(d => d.Method).Distinct().OrderBy(m => m, StringComparer.OrdinalIgnoreCase)];

    private List<DidDocumentViewModel> shownDids =>
    [
        .. dids.Where(d =>
            (filterTrustDomain.Length == 0 || d.TrustDomainName == filterTrustDomain)
            && (filterMethod.Length == 0 || d.Method == filterMethod)
            && (filterStatus.Length == 0 || d.Deactivated == (filterStatus == StatusDeactivated))
            && ListFilterText.Matches(filterText, d.Did, d.Method, d.TrustDomainName, d.TemplateName,
                string.Join(' ', d.VerificationMethods.Select(v => v.KeyAlgorithm)),
                d.Deactivated ? "deactivated" : "active"))
    ];
    private List<TrustDomainOption> trustDomainOptions = new();
    private List<DidTemplateOption> didTemplateOptions = new();

    private bool mintDialogHidden = true;
    private bool detailDialogHidden = true;

    private TrustDomainOption? selectedTrustDomain;
    private DidTemplateOption? selectedDidTemplate;
    private string mintError = string.Empty;
    private DidIssuanceResult? lastMintResult;

    private DidDocumentViewModel? selectedDetail;

    protected override async Task OnInitializedAsync()
    {
        TimeDisplay.OnChanged += StateHasChanged;
        await Access.LoadAsync();
        await LoadAsync();
        await LoadOptionsAsync();
    }

    private async Task LoadAsync() => dids = await IssuanceService.GetAllAsync();

    private async Task LoadOptionsAsync()
    {
        await using var db = await DbFactory.CreateDbContextAsync();
        trustDomainOptions = await db.TrustDomains
            .OrderBy(td => td.Name)
            .Select(td => new TrustDomainOption(td.Id, td.Name))
            .ToListAsync();

        var templates = await TemplateService.GetAllAsync();
        didTemplateOptions = templates
            .Select(t => new DidTemplateOption(t.Id, $"{t.Name} ({t.Method}, {t.KeyAlgorithm})"))
            .ToList();
    }

    private void ShowMintDialog()
    {
        selectedTrustDomain = trustDomainOptions.FirstOrDefault();
        selectedDidTemplate = didTemplateOptions.FirstOrDefault();
        mintError = string.Empty;
        lastMintResult = null;
        mintDialogHidden = false;
    }

    private async Task MintAsync()
    {
        if (selectedTrustDomain == null || selectedDidTemplate == null) return;

        try
        {
            lastMintResult = await IssuanceService.IssueDidAsync(new DidIssuanceRequest(
                TrustDomainId: selectedTrustDomain.Id,
                DidTemplateId: selectedDidTemplate.Id));
            mintError = string.Empty;
            ToastService.ShowSuccess($"Minted {lastMintResult.Did}");
            await LoadAsync();
        }
        catch (Exception ex)
        {
            mintError = ex.Message;
        }
    }

    private void ShowDetail(DidDocumentViewModel vm)
    {
        selectedDetail = vm;
        detailDialogHidden = false;
    }

    private async Task DeactivateAsync(DidDocumentViewModel vm)
    {
        var result = await DialogService.ShowConfirmationAsync(
            $"Deactivate DID '{vm.Did}'? Issued credentials will fail verification.",
            "Confirm Deactivate", "Deactivate", "Cancel");

        if (!result.Cancelled)
        {
            await IssuanceService.DeactivateAsync(vm.Id);
            ToastService.ShowSuccess($"Deactivated {vm.Did}");
            await LoadAsync();
        }
    }

    private record TrustDomainOption(int Id, string Name);
    private record DidTemplateOption(int Id, string Label);

    public void Dispose() => TimeDisplay.OnChanged -= StateHasChanged;
}
