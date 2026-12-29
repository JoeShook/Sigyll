#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Portal.Data.Entities;

/// <summary>
/// One recipe an API client may run in one trust domain. Staff add and remove them; a recipe makes a set of test
/// certificates, keys included, so it is given only where that is wanted.
/// </summary>
public class ApiClientRecipeGrant
{
    public int Id { get; set; }

    public int ApiClientId { get; set; }
    public ApiClient ApiClient { get; set; } = null!;

    /// <summary>
    /// Which trust domain, by the CA's id for it (<c>td_...</c>). This is what the grant goes by. Null only on a
    /// grant made before ids whose trust domain the CA no longer has: such a grant gives nothing.
    /// </summary>
    public string? TrustDomainId { get; set; }

    /// <summary>Which recipe, by the CA's id for it (<c>rcp_...</c>). Null as <see cref="TrustDomainId"/> is.</summary>
    public string? RecipeId { get; set; }

    /// <summary>What the trust domain was called when the grant was made. For people to read; nothing is looked up by it.</summary>
    public string TrustDomainName { get; set; } = string.Empty;

    /// <summary>What the recipe was called when the grant was made. For people to read; nothing is looked up by it.</summary>
    public string RecipeName { get; set; } = string.Empty;

    /// <summary>The staff account that added it, and when.</summary>
    public string GrantedBy { get; set; } = string.Empty;
    public DateTime GrantedAt { get; set; } = DateTime.UtcNow;
}

/// <summary>Where a run of a recipe stands. Stored as a number: never renumber.</summary>
public enum ApiRecipeRunStatus
{
    /// <summary>The run is with the CA.</summary>
    Pending = 0,

    /// <summary>The CA ran it and at least one certificate was made. <see cref="ApiRecipeRun.Made"/> of <see cref="ApiRecipeRun.Asked"/> says how many.</summary>
    Completed = 1,

    /// <summary>Nothing was made; <see cref="ApiRecipeRun.Error"/> says why.</summary>
    Failed = 2,
}

/// <summary>
/// One time an API client ran a recipe. Its certificates are <see cref="ApiCertificate"/> rows that name it
/// (<see cref="ApiCertificate.RecipeRunId"/>). However many certificates a run makes, it counts once towards the
/// client's limits. No private key, P12 or password is here.
/// </summary>
public class ApiRecipeRun
{
    public long Id { get; set; }

    public int ApiClientId { get; set; }
    public ApiClient ApiClient { get; set; } = null!;

    /// <summary>
    /// The trust domain and the recipe that was run, by the CA's ids for them. Null only on a run from before ids
    /// whose trust domain or recipe the CA no longer has.
    /// </summary>
    public string? TrustDomainId { get; set; }
    public string? RecipeId { get; set; }

    /// <summary>What they were called when the recipe was run. For people to read; nothing is looked up by them.</summary>
    public string TrustDomainName { get; set; } = string.Empty;
    public string RecipeName { get; set; } = string.Empty;

    /// <summary>The version of the recipe that was run; null for a run from before recipes had versions.</summary>
    public int? RecipeVersion { get; set; }

    /// <summary>Who the client says asked: free text from the client, not checked.</summary>
    public string? Requester { get; set; }

    public ApiRecipeRunStatus Status { get; set; }

    /// <summary>How many certificates the recipe listed, and how many were made.</summary>
    public int Asked { get; set; }
    public int Made { get; set; }

    /// <summary>Why nothing was made.</summary>
    public string? Error { get; set; }

    /// <summary>The client's Idempotency-Key for this run, kept a day, and a hash of what it asked for.</summary>
    public string? IdempotencyKey { get; set; }
    public string? RequestHash { get; set; }

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    public List<ApiCertificate> Certificates { get; set; } = [];
}
