#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Components;
using Microsoft.FluentUI.AspNetCore.Components;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services;
using Sigyll.UI.Services;

namespace Sigyll.UI.Components.Pages;

// "Merge into…": one profile's uses move to another that makes the same certificates, and the first is removed.
public partial class CertificateProfiles
{
    [Inject] private CertificateProfileMergeService MergeService { get; set; } = null!;

    private static readonly GridSort<CertificateProfile> ByName = GridSort<CertificateProfile>.ByAscending(p => p.Name);

    private bool mergeDialogHidden = true;
    private CertificateProfile? mergeFrom;
    private int mergeIntoId;
    private ProfileMergePreview? mergePreview;
    private bool mergeAddKeys = true;
    private bool mergeAcceptValidity;
    private bool merging;
    private string? mergeError;

    /// <summary>The profiles the chosen one could be merged into: the others of its type.</summary>
    private List<CertificateProfile> MergeChoices => mergeFrom == null
        ? []
        : [.. profiles.Where(p => p.Id != mergeFrom.Id && p.CertificateType == mergeFrom.CertificateType).OrderBy(p => p.Name)];

    private static string Count(int count, string one, string? many = null) =>
        $"{count} {(count == 1 ? one : many ?? one + "s")}";

    private void ShowMergeDialog(CertificateProfile profile)
    {
        mergeFrom = profile;
        mergeIntoId = 0;
        mergePreview = null;
        mergeAddKeys = true;
        mergeAcceptValidity = false;
        mergeError = null;
        mergeDialogHidden = false;
    }

    private async Task OnMergeIntoChangedAsync(int intoId)
    {
        mergeIntoId = intoId;
        mergeError = null;
        mergeAddKeys = true;
        mergeAcceptValidity = false;
        try
        {
            mergePreview = mergeFrom == null || intoId == 0 ? null : await MergeService.PreviewAsync(mergeFrom.Id, intoId);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            mergePreview = null;
            mergeError = $"The two profiles could not be compared: {ex.Message}";
        }
    }

    private async Task MergeAsync()
    {
        if (merging || mergeFrom == null || mergePreview == null) return;
        merging = true;
        mergeError = null;
        try
        {
            var result = await MergeService.MergeAsync(mergeFrom.Id, mergeIntoId, mergeAddKeys, mergeAcceptValidity);
            if (!result.Merged)
            {
                mergeError = result.Error;
                return;
            }

            mergeDialogHidden = true;
            ToastService.ShowCopyableSuccess(
                $"'{mergePreview.From.Name}' was merged into '{mergePreview.Into.Name}', which now answers to that name too.");
            await LoadProfilesAsync();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            mergeError = $"The merge did not happen: {ex.Message}";
        }
        finally
        {
            merging = false;
        }
    }
}
