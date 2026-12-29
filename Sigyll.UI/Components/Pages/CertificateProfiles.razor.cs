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
using Microsoft.FluentUI.AspNetCore.Components;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Pqc;
using Sigyll.Common.ViewModels;
using Sigyll.UI.Components.Shared;
using Sigyll.UI.Services;
using Sigyll.UI.Security;

namespace Sigyll.UI.Components.Pages;

public partial class CertificateProfiles
{
    [Inject] private CertificateProfileService CertificateProfileService { get; set; } = null!;
    [Inject] private SanListService SanListService { get; set; } = null!;
    [Inject] private IDialogService DialogService { get; set; } = null!;
    [Inject] private IToastService ToastService { get; set; } = null!;
    [Inject] private OperatorAccess Access { get; set; } = null!;

    [SupplyParameterFromQuery] public string? Action { get; set; }

    private List<CertificateProfile> profiles = new();

    // The filter above the list: words typed, and one value of each choice ("" is every row).
    private string filterText = string.Empty;
    private string filterType = string.Empty;
    private string filterKey = string.Empty;
    private string filterOrigin = string.Empty;

    private const string OriginPreset = "Presets";
    private const string OriginOwn = "My own";
    private static readonly string[] OriginChoices = [OriginPreset, OriginOwn];
    private static readonly string[] TypeChoices = [.. Enum.GetValues<CertificateType>().Select(GetCertTypeLabel)];

    /// <summary>The key families at least one profile allows, in the order the form lists them.</summary>
    private IReadOnlyList<string> KeyChoices =>
        [.. PqcAlgorithms.ProfileFamilies.Where(family => profiles.Any(p => AllowsFamily(p, family)))];

    private List<CertificateProfile> shownProfiles => [.. profiles.Where(IsShown)];

    private bool IsShown(CertificateProfile profile) =>
        (filterType.Length == 0 || GetCertTypeLabel(profile.CertificateType) == filterType)
        && (filterKey.Length == 0 || AllowsFamily(profile, filterKey))
        && (filterOrigin.Length == 0 || profile.IsPreset == (filterOrigin == OriginPreset))
        && ListFilterText.Matches(filterText, SearchText(profile));

    private static bool AllowsFamily(CertificateProfile profile, string family) =>
        ProfileKeys.AllowedBy(profile).Any(key => FamilyOf(key) == family);

    private static string FamilyOf(string keyName) =>
        PqcAlgorithms.TryGet(keyName, out var pqc) ? pqc.Family : keyName.Split('-')[0];

    /// <summary>Everything about a profile that can be searched for: what the list shows and what Edit shows.</summary>
    private static string?[] SearchText(CertificateProfile profile) =>
    [
        profile.Name,
        profile.Description,
        GetCertTypeLabel(profile.CertificateType),
        string.Join(' ', profile.FormerNames.Select(f => f.Name)),
        string.Join(' ', ProfileKeys.AllowedBy(profile)),
        ((X509KeyUsageFlags)profile.KeyUsageFlags).ToString(),
        profile.ExtendedKeyUsageOids,
        string.Join(' ', ekuOptions.Where(e => (profile.ExtendedKeyUsageOids ?? string.Empty).Contains(e.Oid, StringComparison.Ordinal)).Select(e => e.Name)),
        profile.CertificatePolicyOids,
        profile.SubjectTemplate,
        string.Join(' ', profile.SanLists.Select(s => s.Name)),
        profile.IsPreset ? "preset" : null,
    ];
    private bool dialogHidden = true;
    private bool isEditing;
    private int? editingId;

    // Form fields
    private string? editPublicId;
    private string editName = string.Empty;
    private string editDescription = string.Empty;
    private CertificateType editCertType = CertificateType.EndEntityClient;
    private int editValidityDays = 365;
    private string editKeyAlgorithm = "RSA";
    private string editPqcId = "ML-DSA-87";
    private int editKeySize = 2048;
    private string editEcdsaCurve = "nistP384";
    private string editHashAlgorithm = "SHA256";
    // The keys allowed besides the default, as ticked; one the default's kind rules out is ignored, not unticked.
    private readonly HashSet<string> editOtherKeys = new(StringComparer.OrdinalIgnoreCase);
    private int editKeyUsageFlags = (int)X509KeyUsageFlags.DigitalSignature;
    private bool editIsKeyUsageCritical = true;
    private string editEkuOids = string.Empty;
    private string editCustomEkuOids = string.Empty;
    private HashSet<string> editSelectedEkuOids = new();
    private bool editIsEkuCritical;
    private string editCertificatePolicyOids = string.Empty;
    private string? certificatePolicyError;
    private bool editIsBasicConstraintsCa;
    private bool editIsBasicConstraintsCritical = true;
    private int? editPathLengthConstraint;
    private string editSubjectTemplate = string.Empty;
    private bool editIncludeCdp;
    private string editCdpUrlTemplate = string.Empty;
    private bool editIncludeAia;
    private string editAiaUrlTemplate = string.Empty;
    private string? saveError;
    private bool editSanUri;
    private bool editSanDns;
    private bool editSanEmail;
    private bool editSanIp;
    private bool editSanNpi;
    private List<SanList> availableSanLists = new();
    private HashSet<int> editSelectedSanListIds = new();

    // Options for selects
    private static readonly CertificateType[] certTypes = Enum.GetValues<CertificateType>();
    private static readonly string[] keyAlgorithms = PqcAlgorithms.ProfileFamilies;
    private static readonly int[] rsaKeySizes = [2048, 3072, 4096];
    private static readonly string[] ecdsaCurves = ["nistP256", "nistP384", "nistP521"];

    private static readonly (X509KeyUsageFlags Flag, string Label)[] keyUsageOptions =
    [
        (X509KeyUsageFlags.DigitalSignature, "Digital Signature"),
        (X509KeyUsageFlags.KeyCertSign, "Certificate Signing"),
        (X509KeyUsageFlags.CrlSign, "CRL Signing"),
        (X509KeyUsageFlags.KeyEncipherment, "Key Encipherment"),
        (X509KeyUsageFlags.DataEncipherment, "Data Encipherment"),
        (X509KeyUsageFlags.KeyAgreement, "Key Agreement"),
        (X509KeyUsageFlags.NonRepudiation, "Non-Repudiation"),
    ];

    private static readonly (string Oid, string Name)[] ekuOptions =
    [
        ("1.3.6.1.5.5.7.3.1", "TLS Server Authentication"),
        ("1.3.6.1.5.5.7.3.2", "TLS Client Authentication"),
        ("1.3.6.1.5.5.7.3.3", "Code Signing"),
        ("1.3.6.1.5.5.7.3.4", "Email Protection (S/MIME)"),
        ("1.3.6.1.5.5.7.3.8", "Time Stamping"),
        ("1.3.6.1.5.5.7.3.9", "OCSP Signing"),
        ("1.3.6.1.4.1.311.10.3.12", "Document Signing"),
        ("1.3.6.1.5.5.7.3.17", "IPSEC IKE Intermediate"),
        ("2.16.840.1.113730.4.1", "Netscape SGC"),
        ("1.3.6.1.4.1.311.10.3.3", "Microsoft SGC"),
    ];

    protected override async Task OnInitializedAsync()
    {
        await Access.LoadAsync();
        await LoadProfilesAsync();
        if (Action == "new")
            await ShowAddDialog();
    }

    private async Task LoadProfilesAsync()
    {
        profiles = await CertificateProfileService.GetAllWithSanListsAsync();
    }

    private async Task ShowAddDialog()
    {
        isEditing = false;
        editingId = null;
        ResetForm();
        availableSanLists = await SanListService.GetAllAsync();
        saveError = null;
        dialogHidden = false;
    }

    private async Task ShowEditDialog(CertificateProfile t)
    {
        isEditing = true;
        editingId = t.Id;
        editPublicId = t.PublicId;
        PopulateForm(t);
        availableSanLists = await SanListService.GetAllAsync();
        saveError = null;
        dialogHidden = false;
    }

    private void ResetForm()
    {
        editName = string.Empty;
        editDescription = string.Empty;
        editCertType = CertificateType.EndEntityClient;
        editValidityDays = 365;
        editKeyAlgorithm = "RSA";
        editPqcId = "ML-DSA-87";
        editKeySize = 2048;
        editEcdsaCurve = "nistP384";
        editHashAlgorithm = "SHA256";
        editOtherKeys.Clear();
        editKeyUsageFlags = (int)X509KeyUsageFlags.DigitalSignature;
        editIsKeyUsageCritical = true;
        editEkuOids = string.Empty;
        editCustomEkuOids = string.Empty;
        editSelectedEkuOids.Clear();
        editIsEkuCritical = false;
        editCertificatePolicyOids = string.Empty;
        certificatePolicyError = null;
        editIsBasicConstraintsCa = false;
        editIsBasicConstraintsCritical = true;
        editPathLengthConstraint = null;
        editSubjectTemplate = string.Empty;
        editIncludeCdp = false;
        editCdpUrlTemplate = string.Empty;
        editIncludeAia = false;
        editAiaUrlTemplate = string.Empty;
        editSanUri = false;
        editSanDns = false;
        editSanEmail = false;
        editSanIp = false;
        editSanNpi = false;
        editSelectedSanListIds.Clear();
    }

    private void PopulateForm(CertificateProfile t)
    {
        editName = t.Name;
        editDescription = t.Description ?? string.Empty;
        editCertType = t.CertificateType;
        editValidityDays = t.ValidityDays;
        if (PqcAlgorithms.TryGet(t.KeyAlgorithm, out var pqc))
        {
            editKeyAlgorithm = pqc.Family;
            editPqcId = pqc.Id;
        }
        else
        {
            var canonical = PqcAlgorithms.Canonicalize(t.KeyAlgorithm, t.KeySize);
            if (canonical != null && PqcAlgorithms.TryGet(canonical, out var sized))
            {
                editKeyAlgorithm = sized.Family;
                editPqcId = sized.Id;
            }
            else
            {
                editKeyAlgorithm = t.KeyAlgorithm is "RSA" or "ECDSA" ? t.KeyAlgorithm : "RSA";
            }
        }
        editKeySize = t.KeySize > 0 ? t.KeySize : 2048;
        editEcdsaCurve = t.EcdsaCurve ?? "nistP384";
        editHashAlgorithm = t.HashAlgorithm;
        editOtherKeys.Clear();
        foreach (var key in ProfileKeys.AllowedBy(t).Skip(1))
            editOtherKeys.Add(key);
        editKeyUsageFlags = t.KeyUsageFlags;
        editIsKeyUsageCritical = t.IsKeyUsageCritical;
        editEkuOids = t.ExtendedKeyUsageOids ?? string.Empty;
        // Split stored OIDs into known (checkboxes) and custom (text field)
        editSelectedEkuOids.Clear();
        editCustomEkuOids = string.Empty;
        if (!string.IsNullOrWhiteSpace(editEkuOids))
        {
            var knownOids = ekuOptions.Select(e => e.Oid).ToHashSet();
            var customParts = new List<string>();
            foreach (var oid in editEkuOids.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (knownOids.Contains(oid))
                    editSelectedEkuOids.Add(oid);
                else
                    customParts.Add(oid);
            }
            editCustomEkuOids = string.Join(";", customParts);
        }
        editIsEkuCritical = t.IsExtendedKeyUsageCritical;
        editCertificatePolicyOids = t.CertificatePolicyOids ?? string.Empty;
        ValidateCertificatePolicies();
        editIsBasicConstraintsCa = t.IsBasicConstraintsCa;
        editIsBasicConstraintsCritical = t.IsBasicConstraintsCritical;
        editPathLengthConstraint = t.PathLengthConstraint;
        editSubjectTemplate = t.SubjectTemplate ?? string.Empty;
        editIncludeCdp = t.IncludeCdp;
        editCdpUrlTemplate = t.CdpUrlTemplate ?? string.Empty;
        editIncludeAia = t.IncludeAia;
        editAiaUrlTemplate = t.AiaUrlTemplate ?? string.Empty;

        var sanTypes = (t.SubjectAltNameTypes ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries);
        editSanUri = sanTypes.Contains("URI", StringComparer.OrdinalIgnoreCase);
        editSanDns = sanTypes.Contains("DNS", StringComparer.OrdinalIgnoreCase);
        editSanEmail = sanTypes.Contains("Email", StringComparer.OrdinalIgnoreCase);
        editSanIp = sanTypes.Contains("IP", StringComparer.OrdinalIgnoreCase);
        editSanNpi = sanTypes.Contains("NPI", StringComparer.OrdinalIgnoreCase);

        editSelectedSanListIds = new HashSet<int>(t.SanLists.Select(s => s.Id));
    }

    private CertificateProfile BuildEntityFromForm(CertificateProfile? existing = null)
    {
        var entity = existing ?? new CertificateProfile();
        entity.Name = editName.Trim();
        entity.Description = string.IsNullOrWhiteSpace(editDescription) ? null : editDescription.Trim();
        entity.CertificateType = editCertType;
        entity.ValidityDays = editValidityDays;
        if (editKeyAlgorithm == "RSA")
        {
            entity.KeyAlgorithm = "RSA";
            entity.KeySize = editKeySize;
            entity.EcdsaCurve = null;
            entity.HashAlgorithm = editHashAlgorithm;
        }
        else if (editKeyAlgorithm == "ECDSA")
        {
            entity.KeyAlgorithm = "ECDSA";
            entity.KeySize = 0;
            entity.EcdsaCurve = editEcdsaCurve;
            entity.HashAlgorithm = editHashAlgorithm;
        }
        else
        {
            var pqc = PqcAlgorithms.Require(editPqcId);
            entity.KeyAlgorithm = pqc.Id;
            entity.KeySize = pqc.KeySize;
            entity.EcdsaCurve = null;
            entity.HashAlgorithm = "Pure";
        }
        entity.AllowedKeys = ProfileKeys.Join(OtherKeysTicked, EditDefaultKey);
        entity.KeyUsageFlags = editKeyUsageFlags;
        entity.IsKeyUsageCritical = editIsKeyUsageCritical;
        entity.ExtendedKeyUsageOids = string.IsNullOrWhiteSpace(editEkuOids) ? null : editEkuOids.Trim();
        entity.IsExtendedKeyUsageCritical = editIsEkuCritical;
        entity.CertificatePolicyOids = CertificatePolicyExtension.Normalize(editCertificatePolicyOids);
        entity.IsBasicConstraintsCa = editIsBasicConstraintsCa;
        entity.IsBasicConstraintsCritical = editIsBasicConstraintsCritical;
        entity.PathLengthConstraint = editIsBasicConstraintsCa ? editPathLengthConstraint : null;
        entity.SubjectTemplate = string.IsNullOrWhiteSpace(editSubjectTemplate) ? null : editSubjectTemplate.Trim();
        entity.IncludeCdp = editIncludeCdp;
        entity.CdpUrlTemplate = editIncludeCdp && !string.IsNullOrWhiteSpace(editCdpUrlTemplate) ? editCdpUrlTemplate.Trim() : null;
        entity.IncludeAia = editIncludeAia;
        entity.AiaUrlTemplate = editIncludeAia && !string.IsNullOrWhiteSpace(editAiaUrlTemplate) ? editAiaUrlTemplate.Trim() : null;

        var sanParts = new List<string>();
        if (editSanUri) sanParts.Add("URI");
        if (editSanDns) sanParts.Add("DNS");
        if (editSanEmail) sanParts.Add("Email");
        if (editSanIp) sanParts.Add("IP");
        if (editSanNpi) sanParts.Add("NPI");
        entity.SubjectAltNameTypes = sanParts.Count > 0 ? string.Join(";", sanParts) : null;

        return entity;
    }

    private void ValidateCertificatePolicies()
    {
        var invalid = CertificatePolicyExtension.FindInvalid(editCertificatePolicyOids);
        certificatePolicyError = invalid.Count == 0
            ? null
            : $"Not a valid OID: {string.Join(", ", invalid)}";
    }

    private async Task SaveProfileAsync()
    {
        if (string.IsNullOrWhiteSpace(editName)) return;
        ValidateCertificatePolicies();
        if (certificatePolicyError != null) return;

        var updating = isEditing && editingId.HasValue;
        var entity = BuildEntityFromForm();
        if (updating)
            entity.Id = editingId!.Value;

        try
        {
            entity = await CertificateProfileService.SaveAsync(entity);
            await CertificateProfileService.UpdateSanListsAsync(entity.Id, editSelectedSanListIds);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The dialog stays open with what was typed, and the reason is shown where it can be copied.
            var reason = ex is Microsoft.EntityFrameworkCore.DbUpdateException { InnerException: { } inner } ? inner.Message : ex.Message;
            saveError = $"The profile was not saved: {reason}";
            ToastService.ShowCopyableError(saveError);
            return;
        }

        saveError = null;
        ToastService.ShowCopyableSuccess($"Certificate profile '{entity.Name}' {(updating ? "updated" : "created")}.");

        dialogHidden = true;
        await LoadProfilesAsync();
    }

    private void CloneProfileAsync(CertificateProfile source)
    {
        var clone = new CertificateProfile
        {
            Name = $"Copy of {source.Name}",
            Description = source.Description,
            CertificateType = source.CertificateType,
            KeyAlgorithm = source.KeyAlgorithm,
            KeySize = source.KeySize,
            AllowedKeys = source.AllowedKeys,
            ValidityDays = source.ValidityDays,
            KeyUsageFlags = source.KeyUsageFlags,
            IsKeyUsageCritical = source.IsKeyUsageCritical,
            ExtendedKeyUsageOids = source.ExtendedKeyUsageOids,
            IsExtendedKeyUsageCritical = source.IsExtendedKeyUsageCritical,
            CertificatePolicyOids = source.CertificatePolicyOids,
            IsBasicConstraintsCa = source.IsBasicConstraintsCa,
            IsBasicConstraintsCritical = source.IsBasicConstraintsCritical,
            PathLengthConstraint = source.PathLengthConstraint,
            EcdsaCurve = source.EcdsaCurve,
            HashAlgorithm = source.HashAlgorithm,
            SubjectTemplate = source.SubjectTemplate,
            IncludeCdp = source.IncludeCdp,
            CdpUrlTemplate = source.CdpUrlTemplate,
            IncludeAia = source.IncludeAia,
            AiaUrlTemplate = source.AiaUrlTemplate,
            SubjectAltNameTypes = source.SubjectAltNameTypes,
            IsPreset = false,
        };

        isEditing = false;
        editingId = null;
        PopulateForm(clone);
        saveError = null;
        dialogHidden = false;
    }

    // Impact confirmation dialog state
    private bool impactDialogHidden = true;
    private string impactDialogTitle = "Confirm";
    private string impactDialogMessage = string.Empty;
    private string impactDialogConfirmLabel = "Confirm";
    private List<ImpactItem>? impactDialogImpacts;
    private Func<Task>? impactDialogOnConfirm;
    private bool impactDialogBusy;

    private bool deleteDialogHidden = true;
    private CertificateProfile? deleteProfile;
    private ProfileUses? deleteUses;
    private bool deleting;

    private async Task DeleteProfileAsync(CertificateProfile profile)
    {
        deleteProfile = profile;
        deleteUses = await CertificateProfileService.GetUsesAsync(profile.Id);
        deleting = false;
        deleteDialogHidden = false;
    }

    private async Task ConfirmDeleteProfileAsync()
    {
        if (deleteProfile is not { } profile) return;

        deleting = true;
        try
        {
            await CertificateProfileService.DeleteAsync(profile.Id);
        }
        catch (InvalidOperationException ex)
        {
            // Used since the dialog opened: show what uses it now.
            ToastService.ShowCopyableError(ex.Message);
            deleteUses = await CertificateProfileService.GetUsesAsync(profile.Id);
            return;
        }
        finally
        {
            deleting = false;
        }

        deleteDialogHidden = true;
        ToastService.ShowCopyableSuccess($"Certificate profile '{profile.Name}' deleted.");
        await LoadProfilesAsync();
    }

    private void MoveInsteadOfDelete()
    {
        if (deleteProfile is not { } profile) return;

        deleteDialogHidden = true;
        ShowMergeDialog(profile);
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

    private void ToggleKeyUsageFlag(X509KeyUsageFlags flag, bool enabled)
    {
        if (enabled)
            editKeyUsageFlags |= (int)flag;
        else
            editKeyUsageFlags &= ~(int)flag;
    }

    private bool IsEkuSelected(string oid) => editSelectedEkuOids.Contains(oid);

    private void ToggleEku(string oid, bool enabled)
    {
        if (enabled)
            editSelectedEkuOids.Add(oid);
        else
            editSelectedEkuOids.Remove(oid);
        SyncEkuOids();
    }

    private void SyncEkuOids()
    {
        var all = new List<string>(editSelectedEkuOids);

        // Add any custom OIDs
        if (!string.IsNullOrWhiteSpace(editCustomEkuOids))
        {
            foreach (var oid in editCustomEkuOids.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (!all.Contains(oid))
                    all.Add(oid);
            }
        }

        editEkuOids = all.Count > 0 ? string.Join(";", all) : string.Empty;
    }

    // The default key by name, as the pickers now stand.
    private string EditDefaultKey => editKeyAlgorithm switch
    {
        "RSA" => $"RSA-{editKeySize}",
        "ECDSA" => ProfileKeys.NameOf("ECDSA", 0, editEcdsaCurve),
        _ => editPqcId,
    };

    private bool DefaultIsKem => PqcAlgorithms.IsKem(EditDefaultKey);

    // Every key of the default's kind (signing, or ML-KEM), by family. The default is among them: ticked, and
    // not to be unticked, so a family never looks as if it had a key missing.
    private IEnumerable<(string Family, IReadOnlyList<string> Names)> KeyGroups =>
        ProfileKeys.All
            .Where(k => PqcAlgorithms.IsKem(k) == DefaultIsKem)
            .GroupBy(k => PqcAlgorithms.TryGet(k, out var pqc) ? pqc.Family : k[..k.IndexOf('-')])
            .Select(g => (g.Key, (IReadOnlyList<string>)g.ToList()));

    private bool IsDefaultKey(string key) => key.Equals(EditDefaultKey, StringComparison.OrdinalIgnoreCase);
    private bool IsKeyAllowed(string key) => IsDefaultKey(key) || editOtherKeys.Contains(key);
    private string KeyLabel(string key) => IsDefaultKey(key) ? $"{key} (default)" : key;

    private IEnumerable<string> OtherKeysTicked =>
        KeyGroups.SelectMany(g => g.Names).Where(k => !IsDefaultKey(k) && editOtherKeys.Contains(k));

    private string AllowedSummary
    {
        get
        {
            var others = OtherKeysTicked.Count();
            return others == 0 ? $"only the default, {EditDefaultKey}" : $"{others + 1} keys, {EditDefaultKey} by default";
        }
    }

    // A change of default leaves the key that was the default allowed: it is unticked by hand if it should go.
    private void ChangeDefaultKey(Action change)
    {
        var was = EditDefaultKey;
        change();
        if (!IsDefaultKey(was))
            editOtherKeys.Add(was);
    }

    private void OnKeySizeChanged(int bits) => ChangeDefaultKey(() => editKeySize = bits);

    private void ToggleOtherKey(string name, bool allowed)
    {
        if (allowed) editOtherKeys.Add(name);
        else editOtherKeys.Remove(name);
    }

    // Stops a save: a ticked key that cannot do what the key usages ask.
    private string? KeyListProblem => OtherKeysTicked.Any()
        ? ProfileKeys.ListProblem(
            [EditDefaultKey, .. OtherKeysTicked],
            (X509KeyUsageFlags)editKeyUsageFlags,
            editCertType is CertificateType.RootCa or CertificateType.IntermediateCa)
        : null;

    // Stops a save: a client or server profile whose certificates could sign others.
    private string? AuthorityProblem => ProfileAuthority.Problem(
        editName.Trim(), editCertType, editIsBasicConstraintsCa, (X509KeyUsageFlags)editKeyUsageFlags);

    // Shown under the picker as soon as the algorithm and the key usages disagree, not at issuance.
    private string? KeyUsageMismatch => PqcAlgorithms.KeyUsageMismatch(
        editKeyAlgorithm,
        (X509KeyUsageFlags)editKeyUsageFlags,
        editCertType is CertificateType.RootCa or CertificateType.IntermediateCa);

    private IReadOnlyList<string> PqcParameterIds =>
        PqcAlgorithms.ForFamily(editKeyAlgorithm).Select(a => a.Id).ToArray();

    private void OnKeyAlgorithmChanged(string algorithm) => ChangeDefaultKey(() => SetKeyAlgorithm(algorithm));

    private void SetKeyAlgorithm(string algorithm)
    {
        editKeyAlgorithm = algorithm;
        if (algorithm == "ECDSA")
        {
            SetEcdsaCurve(editEcdsaCurve);
            return;
        }

        if (!PqcAlgorithms.IsProfileFamily(algorithm))
            return;

        if (PqcAlgorithms.ForFamily(algorithm).All(a => a.Id != editPqcId))
            editPqcId = PqcAlgorithms.ForFamily(algorithm)[0].Id;
        editHashAlgorithm = "Pure";
        if (algorithm == "ML-KEM")
            editKeyUsageFlags = (int)X509KeyUsageFlags.KeyAgreement;
    }

    private void OnPqcParameterChanged(string id) => ChangeDefaultKey(() => editPqcId = id);

    private void OnEcdsaCurveChanged(string curve) => ChangeDefaultKey(() => SetEcdsaCurve(curve));

    private void SetEcdsaCurve(string curve)
    {
        editEcdsaCurve = curve;
        editHashAlgorithm = curve switch
        {
            "nistP256" => "SHA256",
            "nistP384" => "SHA384",
            "nistP521" => "SHA512",
            _ => "SHA384"
        };
    }

    private static string GetCertTypeLabel(CertificateType ct) => ct switch
    {
        CertificateType.RootCa => "Root CA",
        CertificateType.IntermediateCa => "Intermediate CA",
        CertificateType.EndEntityClient => "Client",
        CertificateType.EndEntityServer => "Server",
        _ => ct.ToString()
    };

    private static (string bg, string label) GetTypeBadge(CertificateType ct) => ct switch
    {
        CertificateType.RootCa => ("#8b5cf6", "Root CA"),
        CertificateType.IntermediateCa => ("#3b82f6", "Intermediate CA"),
        CertificateType.EndEntityClient => ("#10b981", "Client"),
        CertificateType.EndEntityServer => ("#f59e0b", "Server"),
        _ => ("#666", ct.ToString())
    };

    private static int CountSanItems(string items) =>
        string.IsNullOrWhiteSpace(items) ? 0 :
        items.Split(';', StringSplitOptions.RemoveEmptyEntries).Length;
}
