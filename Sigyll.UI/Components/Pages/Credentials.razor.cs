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
using Sigyll.Vc.Services;
using Sigyll.Vc.ViewModels;
using Sigyll.UI.Security;

namespace Sigyll.UI.Components.Pages;

public partial class Credentials : IDisposable
{
    [Inject] private Services.TimeDisplayService TimeDisplay { get; set; } = null!;
    [Inject] private CredentialIssuanceService IssuanceService { get; set; } = null!;
    [Inject] private CredentialSchemaService SchemaService { get; set; } = null!;
    [Inject] private CredentialVerifier Verifier { get; set; } = null!;
    [Inject] private IDbContextFactory<SigyllDbContext> DbFactory { get; set; } = null!;
    [Inject] private IDialogService DialogService { get; set; } = null!;
    [Inject] private IToastService ToastService { get; set; } = null!;
    [Inject] private OperatorAccess Access { get; set; } = null!;

    private List<IssuedCredentialViewModel> credentials = new();

    // The filter above the list: words typed, and one value of each choice ("" is every row).
    private string filterText = string.Empty;
    private string filterTrustDomain = string.Empty;
    private string filterStatus = string.Empty;

    private const string StatusValid = "Valid";
    private const string StatusRevoked = "Revoked";
    private static readonly string[] StatusChoices = [StatusValid, StatusRevoked];

    private IReadOnlyList<string> TrustDomainChoices =>
        [.. credentials.Select(c => c.TrustDomainName).Distinct().OrderBy(n => n, StringComparer.OrdinalIgnoreCase)];

    private List<IssuedCredentialViewModel> shownCredentials =>
    [
        .. credentials.Where(c =>
            (filterTrustDomain.Length == 0 || c.TrustDomainName == filterTrustDomain)
            && (filterStatus.Length == 0 || c.Revoked == (filterStatus == StatusRevoked))
            && ListFilterText.Matches(filterText, c.TrustDomainName, c.SchemaName, c.IssuerDid, c.SubjectDid,
                c.Format, c.CredentialId, c.ClaimsJson, c.Revoked ? "revoked" : "valid"))
    ];
    private List<TrustDomainOption> trustDomainOptions = new();
    private List<SchemaOption> schemaOptions = new();
    private List<DidOption> issuerOptions = new();

    private bool issueDialogHidden = true;
    private bool detailDialogHidden = true;

    private TrustDomainOption? selectedTrustDomain;
    private SchemaOption? selectedSchema;
    private DidOption? selectedIssuer;
    private string subjectDid = string.Empty;
    private string claimsJson = "{\n  \"name\": \"\",\n  \"role\": \"\"\n}";
    private string issueError = string.Empty;
    private CredentialIssuanceResult? lastIssueResult;

    private IssuedCredentialViewModel? selectedDetail;
    private CredentialVerifyResult? verifyResult;

    protected override async Task OnInitializedAsync()
    {
        TimeDisplay.OnChanged += StateHasChanged;
        await Access.LoadAsync();
        await LoadAsync();
        await LoadOptionsAsync();
    }

    private async Task LoadAsync() => credentials = await IssuanceService.GetAllAsync();

    private async Task LoadOptionsAsync()
    {
        await using var db = await DbFactory.CreateDbContextAsync();

        trustDomainOptions = await db.TrustDomains
            .OrderBy(td => td.Name)
            .Select(td => new TrustDomainOption(td.Id, td.Name))
            .ToListAsync();

        var schemas = await SchemaService.GetAllAsync();
        schemaOptions = schemas
            .Select(s => new SchemaOption(s.Id, $"{s.Name} ({s.Format})"))
            .ToList();

        issuerOptions = await db.DidDocuments
            .Where(d => !d.Deactivated)
            .OrderByDescending(d => d.CreatedAt)
            .Select(d => new DidOption(d.Id, d.Did))
            .ToListAsync();
    }

    private bool CanIssue() =>
        selectedTrustDomain != null &&
        selectedSchema != null &&
        selectedIssuer != null &&
        !string.IsNullOrWhiteSpace(subjectDid) &&
        !string.IsNullOrWhiteSpace(claimsJson);

    private void ShowIssueDialog()
    {
        selectedTrustDomain = trustDomainOptions.FirstOrDefault();
        selectedSchema = schemaOptions.FirstOrDefault();
        selectedIssuer = issuerOptions.FirstOrDefault();
        subjectDid = string.Empty;
        claimsJson = "{\n  \"name\": \"\",\n  \"role\": \"\"\n}";
        issueError = string.Empty;
        lastIssueResult = null;
        issueDialogHidden = false;
    }

    private async Task IssueAsync()
    {
        if (!CanIssue() || selectedTrustDomain == null || selectedSchema == null || selectedIssuer == null) return;

        try
        {
            lastIssueResult = await IssuanceService.IssueAsync(new CredentialIssuanceRequest(
                TrustDomainId: selectedTrustDomain.Id,
                CredentialSchemaId: selectedSchema.Id,
                IssuerDidDocumentId: selectedIssuer.Id,
                SubjectDid: subjectDid.Trim(),
                ClaimsJson: claimsJson));

            issueError = string.Empty;
            ToastService.ShowSuccess($"Issued credential {lastIssueResult.CredentialId}");
            await LoadAsync();
        }
        catch (Exception ex)
        {
            issueError = ex.Message;
        }
    }

    private void ShowDetail(IssuedCredentialViewModel c)
    {
        selectedDetail = c;
        verifyResult = null;
        detailDialogHidden = false;
    }

    private async Task VerifyAsync()
    {
        if (selectedDetail == null) return;
        verifyResult = await Verifier.VerifyAsync(selectedDetail.SignedCredential);
    }

    private async Task RevokeAsync(IssuedCredentialViewModel c)
    {
        var result = await DialogService.ShowConfirmationAsync(
            $"Revoke credential {c.CredentialId}? Sigyll reports it as revoked from then on. The credential carries no status address, so a verifier elsewhere cannot tell.",
            "Confirm Revoke", "Revoke", "Cancel");

        if (!result.Cancelled)
        {
            await IssuanceService.RevokeAsync(c.Id);
            ToastService.ShowSuccess($"Revoked {c.CredentialId}");
            await LoadAsync();
        }
    }

    private record TrustDomainOption(int Id, string Name);
    private record SchemaOption(int Id, string Label);
    private record DidOption(int Id, string Label);

    public void Dispose() => TimeDisplay.OnChanged -= StateHasChanged;
}
