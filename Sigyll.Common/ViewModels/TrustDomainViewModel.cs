#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Common.ViewModels;

public class TrustDomainViewModel
{
    public int Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string? Description { get; set; }
    public List<BaseUrlViewModel> BaseUrls { get; set; } = new();
    public string BaseUrlsDisplay => string.Join("; ", BaseUrls.Select(b => b.Url));
    public int CrlValidityDays { get; set; } = 7;
    public bool Enabled { get; set; } = true;
    public int RootCaCount { get; set; }
    public int TotalCertCount { get; set; }
    public DateTime CreatedAt { get; set; }

    /// <summary>Whether CA keys in this trust domain must be held in an HSM.</summary>
    public bool RequireHardwareKeys { get; set; }
    public bool ApiSoftwareP12 { get; set; }
    public bool ApiP12IncludesRoot { get; set; } = true;

    /// <summary>What happens when a post-quantum certificate would be issued under a classical CA.</summary>
    public Sigyll.Common.Data.Entities.PqcChainPolicy PqcChainPolicy { get; set; }

    /// <summary>CAs in this trust domain that hold a private key outside an HSM.</summary>
    public int NonHardwareCaKeyCount { get; set; }
}

public class BaseUrlViewModel
{
    public string Url { get; set; } = string.Empty;
    public string? PublishingBasePath { get; set; }
}

/// <summary>A certificate profile, and whether a trust domain offers it.</summary>
public sealed record OfferedProfileViewModel(
    int Id, string Name, string? Description, Sigyll.Common.Data.Entities.CertificateType CertificateType, bool Offered);
