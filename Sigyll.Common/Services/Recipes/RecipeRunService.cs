#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Issuance;
using Sigyll.Common.Validators;
using Sigyll.Common.ViewModels;
using Sigyll.Contracts;

namespace Sigyll.Common.Services.Recipes;

/// <summary>
/// Runs a recipe for an API client of the portal (<see cref="RecipeRunApiRequest"/>): every certificate the recipe
/// lists is issued with a key made here and handed back as a P12 under the client's password, as one request for
/// a certificate with a made key is (<see cref="ClientIssuanceService"/>), so the profile, the trust domain's
/// policies and the audit trail apply to each unchanged.
/// <para>
/// A recipe is the only way a certificate with a deliberate fault is made, and it is run only where both hold:
/// the trust domain offers the recipe, and the trust domain makes keys for API clients.
/// </para>
/// <para>
/// Everything that can be checked is checked before the first certificate is issued. If one still fails after
/// that, the rest are made all the same and the result says which failed: a certificate that was issued is never
/// left out of the answer.
/// </para>
/// </summary>
public sealed class RecipeRunService(
    IDbContextFactory<SigyllDbContext> dbFactory,
    IOperatorContext operatorContext,
    ClientIssuanceService clientIssuance,
    CertificateManagementService management,
    AuditTrail? audit = null,
    TimeProvider? time = null)
{
    private readonly AuditTrail _audit = audit ?? new AuditTrail(dbFactory, operatorContext);
    private readonly TimeProvider _time = time ?? TimeProvider.System;

    /// <summary>What the portal is told when a run does not say which recipe, by id.</summary>
    public const string NoRecipeId = "A recipe run names its recipe by id (recipeId).";

    /// <summary>What an operator or the portal is told when a trust domain does not offer a recipe.</summary>
    public static string NotOffered(string recipeName, string trustDomainName) =>
        $"Recipe '{recipeName}' is not offered in Trust Domain '{trustDomainName}'. Offer it in the trust domain's settings.";

    /// <summary>What the portal is told when the certificate it wants renewed is no longer one the recipe makes.</summary>
    public static string NoSuchEntry(string recipeName, string entryId) =>
        $"Recipe '{recipeName}' no longer makes the certificate with id '{entryId}'.";

    /// <summary>What the portal is told when a run names entries the recipe does not have.</summary>
    public static string UnknownEntries(string recipeName, IEnumerable<string> entryIds) =>
        $"Recipe '{recipeName}' has no certificate with id {string.Join(", ", entryIds.Select(id => $"'{id}'"))}.";

    /// <summary>What a portal older than entry ids is told when it asks for one certificate by its label.</summary>
    public const string ByLabelRefused =
        "One certificate of a recipe is asked for by its entry id (onlyEntryId), not its label. The portal is older than the CA. Nothing was issued.";

    public async Task<RecipeRunApiResult> RunAsync(RecipeRunApiRequest request, CancellationToken ct = default)
    {
        var identity = await operatorContext.DemandAsync(Permission.Operate, Permission.IssueFromRa);

        if (string.IsNullOrWhiteSpace(request.ClientRef))
            return RecipeRunApiResult.Failure("The run does not say which API client it is for (clientRef).");
        if (string.IsNullOrWhiteSpace(request.ClientId))
            return RecipeRunApiResult.Failure("The run does not say which API client it is for (clientId).");
        if (request.AuthorizedExchangePurposes is null)
            return RecipeRunApiResult.Failure(
                "The run does not say which exchange purposes the client is authorized for (authorizedExchangePurposes; an empty list for none).");
        if (RaOrganization.Problem(request.OrganizationId, request.AuthorizedExchangePurposes) is { } organizationProblem)
            return RecipeRunApiResult.Failure(organizationProblem);
        if (request.OnlyLabel is not null)
            return RecipeRunApiResult.Failure(ByLabelRefused);
        if (request.OnlyEntryId is not null && request.EntryIds is not null)
            return RecipeRunApiResult.Failure("A run names one entry to renew (onlyEntryId) or the entries to make (entryIds), not both.");
        if (request.EntryIds is { } asked
            && (asked.Count == 0 || asked.Any(string.IsNullOrWhiteSpace) || asked.Distinct(StringComparer.Ordinal).Count() != asked.Count))
            return RecipeRunApiResult.Failure("entryIds names at least one entry, each once.");
        if (string.IsNullOrEmpty(request.P12Password))
            return RecipeRunApiResult.Failure("A P12 password is required: Sigyll makes the keys.");
        if (request.RequestedSans.Count == 0)
            return RecipeRunApiResult.Failure("At least one Subject Alternative Name is required.");
        if (request.RequestedSans.Count > ClientIssuanceService.MaxSans)
            return RecipeRunApiResult.Failure($"At most {ClientIssuanceService.MaxSans} Subject Alternative Names can be requested.");

        var sans = new List<SanEntry>();
        foreach (var san in request.RequestedSans)
        {
            if (ClientIssuanceService.ParseSanType(san.Type) is not { } type || string.IsNullOrWhiteSpace(san.Value))
                return RecipeRunApiResult.Failure(
                    $"Subject Alternative Name '{san.Type}:{san.Value}' is not understood. Types are uri, dns, email, ip and npi.");
            sans.Add(new SanEntry(type, san.Value));
        }

        List<PlannedEntry> planned;
        TrustDomain trustDomain;
        CertificateRecipe recipe;
        await using (var db = await dbFactory.CreateDbContextAsync(ct))
        {
            var foundTrustDomain = await TrustDomainNames.FindEnabledAsync(db, request.TrustDomainId, ct);
            if (foundTrustDomain is null)
                return RecipeRunApiResult.Failure($"Unknown or disabled trust domain '{request.TrustDomainId}'.");
            trustDomain = foundTrustDomain;

            var withEntries = db.CertificateRecipes.AsNoTracking()
                .Include(r => r.Entries.OrderBy(e => e.Position)).ThenInclude(e => e.CertificateProfile);
            var foundRecipe = string.IsNullOrWhiteSpace(request.RecipeId)
                ? null
                : await withEntries.FirstOrDefaultAsync(r => r.PublicId == request.RecipeId, ct);
            if (foundRecipe is null)
                return RecipeRunApiResult.Failure(string.IsNullOrWhiteSpace(request.RecipeId)
                    ? NoRecipeId
                    : NotOffered(request.RecipeId, trustDomain.Name), refused: true);
            if (!await db.TrustDomainCertificateRecipes.AnyAsync(
                    o => o.TrustDomainId == trustDomain.Id && o.CertificateRecipeId == foundRecipe.Id, ct))
                return RecipeRunApiResult.Failure(NotOffered(foundRecipe.Name, trustDomain.Name), refused: true);
            recipe = foundRecipe;

            if (!trustDomain.ApiSoftwareP12)
                return RecipeRunApiResult.Failure(
                    $"Trust domain '{trustDomain.Name}' does not make keys for API clients, so no recipe can be run in it.", refused: true);
            if (recipe.Entries.Count == 0)
                return RecipeRunApiResult.Failure($"Recipe '{recipe.Name}' lists no certificates.");

            // One certificate of a set is renewed: only its entry is made, as the recipe has it now.
            var entries = recipe.Entries;
            if (request.OnlyEntryId is { } only)
            {
                entries = [.. recipe.Entries.Where(e => e.PublicId == only)];
                if (entries.Count == 0)
                    return RecipeRunApiResult.Failure(NoSuchEntry(recipe.Name, only), refused: true);
            }
            // A set gains what the recipe gained: only the entries named are made, as a full run would make them.
            else if (request.EntryIds is { } some)
            {
                var unknown = some.Where(id => recipe.Entries.All(e => e.PublicId != id)).ToList();
                if (unknown.Count > 0)
                    return RecipeRunApiResult.Failure(UnknownEntries(recipe.Name, unknown));
                entries = [.. recipe.Entries.Where(e => some.Contains(e.PublicId, StringComparer.Ordinal))];
            }

            var offeredProfileIds = (await db.TrustDomainCertificateProfiles
                .Where(o => o.TrustDomainId == trustDomain.Id).Select(o => o.CertificateProfileId).ToListAsync(ct)).ToHashSet();

            planned = [];
            var now = _time.GetUtcNow();
            foreach (var entry in entries)
            {
                var profile = entry.CertificateProfile;
                if (!offeredProfileIds.Contains(profile.Id))
                    return RecipeRunApiResult.Failure(
                        $"Recipe '{recipe.Name}' can't be run: {TrustDomainProfiles.NotOffered(profile.Name, trustDomain.Name)}");

                // Said before anything is issued, so a recipe is never left half made over a key.
                if (ProfileKeys.Refusal(profile, entry.KeyAlgorithm) is { } keyNotAllowed)
                    return RecipeRunApiResult.Failure(
                        $"Recipe '{recipe.Name}' can't be run: '{entry.Label}' asks for a key its profile no longer allows. {keyNotAllowed}");

                // Each certificate gets the names of the kinds its profile asks for.
                var wanted = IssuanceValidator.ParseSanTypes(profile.SubjectAltNameTypes);
                var own = wanted.Count == 0 ? sans : sans.Where(s => wanted.Contains(s.Type)).ToList();
                var missing = wanted.Where(t => own.All(s => s.Type != t)).ToList();
                if (own.Count == 0 || missing.Count > 0)
                    return RecipeRunApiResult.Failure(
                        $"Recipe '{recipe.Name}' needs a Subject Alternative Name of type " +
                        $"{string.Join(", ", (missing.Count > 0 ? missing : wanted).Select(IssuanceValidator.SanTypeDisplayName))} " +
                        $"for '{entry.Label}' (profile '{profile.Name}').");

                // Asked of the names as the client sent them, before anything is made, so a run is refused whole
                // and not after some of its certificates exist. A faulted entry's own name keeps the purpose
                // (RecipeEntryNames), and the gate asks the same of it again.
                if (await ClientIssuanceService.NamesRefusalAsync(db, trustDomain, own, request.AuthorizedExchangePurposes, profile.CertificateType, ct) is { } namesRefused)
                {
                    await _audit.RecordAsync(identity, AuditActions.RecipeRun,
                        CertificateRecipeService.Target(recipe) with { TrustDomainId = trustDomain.Id },
                        $"Refused in '{trustDomain.Name}' for API client {request.ClientRef}, '{entry.Label}': {namesRefused}",
                        succeeded: false, ct: CancellationToken.None);
                    return new RecipeRunApiResult { Error = namesRefused, Refused = true, NamesRefused = true };
                }

                var fault = RecipeFault.Find(entry.Fault);
                if (entry.Fault is not null && fault is null)
                    return RecipeRunApiResult.Failure($"Recipe '{recipe.Name}' has an unknown fault '{entry.Fault}' on '{entry.Label}'.");

                // A certificate that is wrong on purpose is named for its entry, so its name says which it is.
                // One that replaces another already has those names.
                var names = fault is null || request.OnlyEntryId is not null
                    ? own
                    : [.. own.Select(s => s with { Value = RecipeEntryNames.Faulted(WireType(s.Type), s.Value, entry.Label) })];
                var plan = new RecipeCertificatePlan(names, entry.ValidityDays ?? profile.ValidityDays, now);
                fault?.Apply(plan);
                planned.Add(new PlannedEntry(entry, plan));
            }
        }

        var results = new List<RecipeRunEntryResult>(planned.Count);
        foreach (var (entry, plan) in planned)
        {
            var wire = plan.SubjectAltNames.Select(ToWire).ToList();
            var result = new RecipeRunEntryResult
            {
                EntryId = entry.PublicId,
                Label = entry.Label,
                Description = entry.Description,
                ProfileId = entry.CertificateProfile.PublicId,
                ProfileName = entry.CertificateProfile.Name,
                Fault = entry.Fault,
                Fingerprint = RecipeFingerprint.Of(entry),
                SubjectAltNames = wire,
            };
            results.Add(result);

            // The client may have hung up; what is issued from here on must still be answered for, so no cancellation.
            result.Certificate = await clientIssuance.IssueAsync(new ClientIssuanceApiRequest
            {
                TrustDomainId = trustDomain.PublicId,
                ProfileId = entry.CertificateProfile.PublicId,
                ClientId = request.ClientId,
                ClientRef = $"{request.ClientRef}, recipe '{recipe.Name}', '{entry.Label}'",
                RequesterRef = request.RequesterRef,
                AuthorizedExchangePurposes = request.AuthorizedExchangePurposes,
                OrganizationId = request.OrganizationId,
                Origin = request.Origin,
                KeyAlgorithm = entry.KeyAlgorithm,
                P12Password = request.P12Password,
                Subject = request.Subject,
                RequestedSans = wire,
                ValidityDays = plan.Window is null ? plan.ValidityDays : null,
            }, plan.Window, plan.UntrustedIssuer, recipe.PublicId, CancellationToken.None);

            if (!result.Certificate.Success || plan.RevokeWith is not { } reason)
                continue;

            var revoked = await management.RevokeForClientAsync(
                result.Certificate.SerialNumber!, (int)reason, request.ClientId, request.ClientRef, $"recipe '{recipe.Name}'", CancellationToken.None);
            if (revoked.Success)
            {
                result.RevokedAt = revoked.RevokedAt;
                result.RevocationReason = (int)reason;
                result.Warning = revoked.CrlError;
            }
            else
            {
                result.Warning = $"The certificate was issued but not revoked: {revoked.Error}";
            }
        }

        var made = results.Where(r => r.Certificate.Success).Select(r => r.Label).ToList();
        var failed = results.Where(r => !r.Certificate.Success).Select(r => $"{r.Label} ({r.Certificate.Error})").ToList();
        await _audit.RecordAsync(identity, AuditActions.RecipeRun,
            CertificateRecipeService.Target(recipe) with { TrustDomainId = trustDomain.Id },
            (request.OnlyEntryId is not null ? $"'{results[0].Label}' renewed"
                : request.EntryIds is not null ? $"Run for {results.Count} of its {recipe.Entries.Count} certificate(s)"
                : "Run") + $" in '{trustDomain.Name}' for API client {request.ClientRef}" +
            (string.IsNullOrWhiteSpace(request.RequesterRef) ? "" : $" (requester: {request.RequesterRef.Trim()})") +
            $". Made {made.Count} of {results.Count}" + (made.Count > 0 ? $": {string.Join(", ", made)}." : ".") +
            (failed.Count > 0 ? $" Failed: {string.Join("; ", failed)}." : ""),
            succeeded: failed.Count == 0, ct: CancellationToken.None);

        return new RecipeRunApiResult { Success = true, RecipeVersion = recipe.Version, Entries = results };
    }

    private sealed record PlannedEntry(CertificateRecipeEntry Entry, RecipeCertificatePlan Plan);

    private static ApiSanEntry ToWire(SanEntry san) => new() { Type = WireType(san.Type), Value = san.Value };

    private static string WireType(SanType type) => type switch
    {
        SanType.Uri => "uri",
        SanType.Dns => "dns",
        SanType.Email => "email",
        SanType.IpAddress => "ip",
        SanType.Npi => "npi",
        _ => type.ToString().ToLowerInvariant(),
    };
}
