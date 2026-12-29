#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Common.Data.Entities;

/// <summary>
/// A named set of test certificates made in one go: each <see cref="CertificateRecipeEntry"/> is one certificate,
/// with its profile, the key Sigyll makes for it, and at most one deliberate fault. A recipe is run for an API
/// client of the portal, in a trust domain that offers it (<see cref="TrustDomainCertificateRecipe"/>); no trust
/// domain offers a recipe until an Admin says so. See <see cref="Services.Recipes.RecipeRunService"/>.
/// </summary>
public class CertificateRecipe
{
    public int Id { get; set; }

    /// <summary>
    /// What the portal, its API clients and exports know this by (<see cref="PublicIds"/>). Set when the row is
    /// made, never changed, never given to another.
    /// </summary>
    public string PublicId { get; set; } = PublicIds.New(PublicIds.Recipe);

    public string Name { get; set; } = string.Empty;
    public string? Description { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    /// <summary>When the recipe was last changed: its name, its description or what it makes.</summary>
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// Goes up by one each time the recipe is changed, from 1. A client that kept the version a set was made from
    /// sees from this that the recipe is no longer what it was.
    /// </summary>
    public int Version { get; set; } = 1;

    /// <summary>The certificates the recipe makes, in <see cref="CertificateRecipeEntry.Position"/> order.</summary>
    public List<CertificateRecipeEntry> Entries { get; set; } = [];

    public ICollection<TrustDomainCertificateRecipe> OfferedIn { get; set; } = new List<TrustDomainCertificateRecipe>();

    /// <summary>The names the recipe had before; it still answers to them.</summary>
    public ICollection<CertificateRecipeFormerName> FormerNames { get; set; } = new List<CertificateRecipeFormerName>();
}

/// <summary>
/// A name a recipe had before it was renamed. The portal's grants and its API clients know a recipe by name; the
/// recipe answers to the names it had, so a rename does not take a grant away.
/// </summary>
public class CertificateRecipeFormerName
{
    public int Id { get; set; }

    /// <summary>The name the recipe had. No other recipe may take it while it is listed.</summary>
    public string Name { get; set; } = string.Empty;

    public int CertificateRecipeId { get; set; }
    public CertificateRecipe CertificateRecipe { get; set; } = null!;

    public DateTime RenamedAt { get; set; } = DateTime.UtcNow;

    /// <summary>The operator who renamed it.</summary>
    public string? RenamedBy { get; set; }
}

/// <summary>One certificate a recipe makes.</summary>
public class CertificateRecipeEntry
{
    public int Id { get; set; }

    public int CertificateRecipeId { get; set; }
    public CertificateRecipe CertificateRecipe { get; set; } = null!;

    /// <summary>Where the entry comes in the recipe, from 0.</summary>
    public int Position { get; set; }

    /// <summary>
    /// What the certificate is called within the recipe, and its P12's file name without the extension: lowercase
    /// letters, digits and hyphens, unique in the recipe.
    /// </summary>
    public string Label { get; set; } = string.Empty;

    /// <summary>One line saying what the certificate is for.</summary>
    public string? Description { get; set; }

    public int CertificateProfileId { get; set; }
    public CertificateProfile CertificateProfile { get; set; } = null!;

    /// <summary>The key Sigyll makes: one of <see cref="Contracts.ClientKeyAlgorithms.All"/>.</summary>
    public string KeyAlgorithm { get; set; } = string.Empty;

    /// <summary>How long the certificate is valid. Null: the profile's own. Never longer than the profile's.</summary>
    public int? ValidityDays { get; set; }

    /// <summary>What is deliberately wrong with the certificate: a <see cref="Services.Recipes.RecipeFault.Name"/>, or null for none.</summary>
    public string? Fault { get; set; }
}

/// <summary>One recipe a trust domain offers: a recipe is run in a trust domain only when it has a row here.</summary>
public class TrustDomainCertificateRecipe
{
    public int TrustDomainId { get; set; }
    public TrustDomain TrustDomain { get; set; } = null!;

    public int CertificateRecipeId { get; set; }
    public CertificateRecipe CertificateRecipe { get; set; } = null!;
}
