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

    /// <summary>The id the portal and its API clients know the trust domain by; it never changes.</summary>
    public string PublicId { get; set; } = string.Empty;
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

    /// <summary>The trust frameworks this trust domain adopted, in the order they were adopted.</summary>
    public List<AdoptedFrameworkViewModel> Frameworks { get; set; } = [];

    /// <summary>The CA chosen to sign orders from the portal and its API, if one is.</summary>
    public int? OrderIssuingCaId { get; set; }

    /// <summary>The CAs here that can sign, for choosing which signs orders: intermediates first, then by name.</summary>
    public List<OrderIssuerChoice> OrderIssuers { get; set; } = [];

    /// <summary>
    /// Whether an order would be refused for want of a choice: several CAs could sign and none is chosen, or the
    /// chosen one can no longer sign.
    /// </summary>
    public bool OrdersNeedAnIssuer
    {
        get
        {
            if (OrderIssuingCaId is { } chosen) return OrderIssuers.All(c => c.Id != chosen);
            var intermediates = OrderIssuers.Count(c => c.IsIntermediate);
            return intermediates > 1 || (intermediates == 0 && OrderIssuers.Count > 1);
        }
    }

    /// <summary>What happens when a post-quantum certificate would be issued under a classical CA.</summary>
    public Sigyll.Common.Data.Entities.PqcChainPolicy PqcChainPolicy { get; set; }

    /// <summary>CAs in this trust domain that hold a private key outside an HSM.</summary>
    public int NonHardwareCaKeyCount { get; set; }
}

/// <summary>A trust framework a trust domain adopted: its id in code, and its settings there as JSON.</summary>
public sealed class AdoptedFrameworkViewModel
{
    public string FrameworkId { get; set; } = string.Empty;
    public string Settings { get; set; } = "{}";
    public DateTime AdoptedAt { get; set; }
    public string AdoptedBy { get; set; } = string.Empty;
}

/// <summary>A trust framework a trust domain is to follow, with its settings there as JSON (null for none).</summary>
public sealed record WantedFramework(string FrameworkId, string? Settings = null);

/// <summary>A CA that can sign, as offered when choosing which signs a trust domain's orders.</summary>
public sealed class OrderIssuerChoice
{
    public int Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public bool IsIntermediate { get; set; }
}

public class BaseUrlViewModel
{
    public string Url { get; set; } = string.Empty;
    public string? PublishingBasePath { get; set; }
}

/// <summary>A certificate profile, and whether a trust domain offers it.</summary>
public sealed record OfferedProfileViewModel(
    int Id, string Name, string? Description, Sigyll.Common.Data.Entities.CertificateType CertificateType, bool Offered);
