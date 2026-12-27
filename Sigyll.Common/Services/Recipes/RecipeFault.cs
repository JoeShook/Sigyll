#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography.X509Certificates;
using Sigyll.Common.ViewModels;
using Sigyll.Contracts;

namespace Sigyll.Common.Services.Recipes;

/// <summary>
/// What a recipe asks of the CA for one certificate, before a fault has its say: the names, how long it is valid,
/// and nothing wrong with it. A <see cref="RecipeFault"/> changes it.
/// </summary>
public sealed class RecipeCertificatePlan(IReadOnlyList<SanEntry> subjectAltNames, int validityDays, DateTimeOffset now)
{
    /// <summary>
    /// The names the certificate gets: the client's own for a good certificate, and for a faulted one those names
    /// with the entry's label added (<see cref="Contracts.RecipeEntryNames"/>).
    /// </summary>
    public IReadOnlyList<SanEntry> SubjectAltNames { get; set; } = subjectAltNames;

    /// <summary>How long the certificate is valid, in days.</summary>
    public int ValidityDays { get; } = validityDays;

    /// <summary>When the recipe is run.</summary>
    public DateTimeOffset Now { get; } = now;

    /// <summary>The dates the certificate is valid between, when they are not "from now, for <see cref="ValidityDays"/>".</summary>
    internal ValidityWindow? Window { get; set; }

    /// <summary>Set to have the certificate revoked as soon as it is issued, with this reason.</summary>
    public X509RevocationReason? RevokeWith { get; set; }

    /// <summary>Set to have the certificate signed by a CA made for it and thrown away, in place of the trust domain's.</summary>
    public bool UntrustedIssuer { get; set; }
}

/// <summary>
/// Something deliberately wrong with a certificate a recipe makes, so that software which should refuse such a
/// certificate can be shown one. A fault has a name recipes store, words that say what it does, and the change it
/// makes to the <see cref="RecipeCertificatePlan"/>. A new fault is one more entry in <see cref="All"/>. Faults
/// exist only here: nothing but a recipe run applies one.
/// </summary>
public sealed class RecipeFault
{
    private readonly Action<RecipeCertificatePlan> _apply;

    private RecipeFault(string name, string title, string description, Action<RecipeCertificatePlan> apply)
    {
        Name = name;
        Title = title;
        Description = description;
        _apply = apply;
    }

    /// <summary>The name recipes store and the API speaks, for example <c>expired</c>.</summary>
    public string Name { get; }

    /// <summary>A word or two for a list.</summary>
    public string Title { get; }

    /// <summary>What the fault does, in a sentence.</summary>
    public string Description { get; }

    public void Apply(RecipeCertificatePlan plan) => _apply(plan);

    /// <summary>How long ago an expired certificate stopped being valid: well outside any allowance for clocks that disagree.</summary>
    public static readonly TimeSpan ExpiredFor = TimeSpan.FromDays(1);

    public static readonly RecipeFault Expired = new("expired", "Expired",
        "The certificate's validity ended a day before it was made.",
        plan =>
        {
            var notAfter = plan.Now - ExpiredFor;
            plan.Window = new ValidityWindow(notAfter.AddDays(-plan.ValidityDays), notAfter);
        });

    public static readonly RecipeFault Revoked = new("revoked", "Revoked",
        "The certificate is revoked as soon as it is issued, and is on its CA's next CRL.",
        plan => plan.RevokeWith = X509RevocationReason.CessationOfOperation);

    // Every faulted certificate is named for its entry and not as the client asked (RecipeEntryNames), so this
    // fault needs to change nothing more: the name is all that is wrong with the certificate.
    public static readonly RecipeFault WrongName = new("wrongName", "Wrong name",
        "The certificate is good in every way but one: its names are not the ones the client asked for.",
        _ => { });

    public static readonly RecipeFault Untrusted = new(RecipeFaultCodes.Untrusted, "Untrusted issuer",
        "The certificate is signed by a CA made for this one certificate and thrown away, so no one trusts it. " +
        "That CA's certificate comes back as the chain and is in the P12. The CRL and issuer addresses in the " +
        "certificate lead nowhere (untrusted-test-ca.invalid), and the certificate cannot be revoked: there is " +
        "no CA left to revoke it.",
        plan => plan.UntrustedIssuer = true);

    /// <summary>Every fault there is, in the order they are offered.</summary>
    public static readonly IReadOnlyList<RecipeFault> All = [Expired, Revoked, WrongName, Untrusted];

    /// <summary>The fault of that name, or null. Names are matched exactly.</summary>
    public static RecipeFault? Find(string? name) => All.FirstOrDefault(f => f.Name == name);

}
