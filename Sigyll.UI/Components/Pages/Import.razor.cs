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
using Microsoft.JSInterop;
using Sigyll.Common.Services;
using Sigyll.Common.ViewModels;
using Sigyll.UI.Security;
using Sigyll.UI.Services;

namespace Sigyll.UI.Components.Pages;

public partial class Import
{
    [Inject] private CertificateImportService ImportService { get; set; } = null!;
    [Inject] private ImportFolder ImportFolder { get; set; } = null!;
    [Inject] private OperatorAccess Access { get; set; } = null!;
    [Inject] private IToastService ToastService { get; set; } = null!;
    [Inject] private IJSRuntime JS { get; set; } = null!;

    protected override async Task OnInitializedAsync() => await Access.LoadAsync();

    // A folder in the import folder; empty for all of it.
    private string folder = string.Empty;
    private string? scanError;
    private bool scanned;
    private string pfxPassword = string.Empty;
    private bool isScanning;
    private bool isImporting;
    private List<ImportPreviewViewModel> previews = new();
    private List<(string trustDomain, int imported, List<string> errors)> importResults = new();

    // Passwords for single files the default password doesn't open, by full path. Kept for the page's lifetime so
    // a re-scan doesn't ask again; never stored anywhere else until the files are imported.
    private readonly Dictionary<string, string> filePasswords = new(StringComparer.OrdinalIgnoreCase);
    private readonly Queue<string> passwordQueue = new();
    private bool passwordDialogHidden = true;
    private string? passwordFile;
    private string filePassword = string.Empty;
    private string? passwordError;

    private async Task ScanAsync()
    {
        importResults.Clear();
        await LookAsync();
        AskForPasswords(previews.SelectMany(p => p.FilesNeedingPassword));
    }

    private async Task LookAsync()
    {
        isScanning = true;
        scanError = null;
        scanned = false;
        previews = [];
        try
        {
            previews = await Task.Run(() => ImportService.ScanCertStoreAsync(folder, pfxPassword, filePasswords));
            scanned = true;
        }
        catch (ImportFolderException ex)
        {
            scanError = ex.Message;
        }
        finally
        {
            isScanning = false;
        }
    }

    private async Task CopySettingAsync()
    {
        if (await JS.InvokeAsync<bool>("sigilCopyText", ImportFolder.VariableName))
            ToastService.ShowSuccess("Setting name copied");
        else
            ToastService.ShowError("The browser would not copy it. Select the text and copy it by hand.");
    }

    /// <summary>Asks, one file at a time, for the password of each file the default password doesn't open.</summary>
    private void AskForPasswords(IEnumerable<string> files)
    {
        passwordQueue.Clear();
        foreach (var file in files)
            passwordQueue.Enqueue(file);
        AskNext();
    }

    private void AskNext()
    {
        filePassword = string.Empty;
        passwordError = null;
        if (passwordQueue.TryDequeue(out var file))
        {
            passwordFile = file;
            passwordDialogHidden = false;
        }
        else
        {
            passwordFile = null;
            passwordDialogHidden = true;
        }
    }

    private async Task UsePasswordAsync()
    {
        if (passwordFile == null) return;

        string? refused = null;
        try
        {
            if (!await ImportService.FileOpensAsync(passwordFile, filePassword))
                refused = "Incorrect password. Try again.";
        }
        catch (Exception ex) when (ex is ImportFolderException or IOException or UnauthorizedAccessException)
        {
            refused = ex.Message;
        }
        if (refused != null)
        {
            passwordError = refused;
            filePassword = string.Empty;
            return;
        }

        filePasswords[passwordFile] = filePassword;
        await NextOrRescanAsync();
    }

    private Task SkipPasswordAsync() => NextOrRescanAsync();

    private async Task CancelPasswordsAsync()
    {
        passwordQueue.Clear();
        await NextOrRescanAsync();
    }

    /// <summary>The next file, or, after the last one, a new scan so the preview counts the files that now open.</summary>
    private async Task NextOrRescanAsync()
    {
        if (passwordQueue.Count > 0)
        {
            AskNext();
            return;
        }

        passwordDialogHidden = true;
        passwordFile = null;
        await LookAsync();
    }

    /// <summary>A file's path in the import folder, for the password prompt.</summary>
    private string DisplayPath(string? file) =>
        file == null || ImportFolder.Folder is not { } root ? string.Empty : Path.GetRelativePath(root, file);

    private async Task ImportSingleAsync(ImportPreviewViewModel preview)
    {
        isImporting = true;

        try
        {
            var (imported, errors) = await ImportService.ImportTrustDomainAsync(
                preview.DirectoryPath, pfxPassword, filePasswords);

            importResults.Add((preview.TrustDomainName, imported, errors));

            // Remove from preview list after import
            previews.Remove(preview);
        }
        finally
        {
            isImporting = false;
        }
    }

    private async Task ImportAllAsync()
    {
        isImporting = true;

        try
        {
            var toImport = previews.Where(p => p.IsValid).ToList();
            foreach (var preview in toImport)
            {
                var (imported, errors) = await ImportService.ImportTrustDomainAsync(
                    preview.DirectoryPath, pfxPassword, filePasswords);

                importResults.Add((preview.TrustDomainName, imported, errors));
                previews.Remove(preview);
                StateHasChanged();
            }
        }
        finally
        {
            isImporting = false;
        }
    }
}
