#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Pkcs10Request = System.Security.Cryptography.X509Certificates.CertificateRequest;

namespace Sigyll.Portal.Services.Acme;

/// <summary>What an ACME operation answers with. The endpoint adds the nonce and index link.</summary>
public sealed record AcmeResponse(int Status, JsonNode? Body = null)
{
    public string? Location { get; init; }

    /// <summary>A <c>Link</c> header with <c>rel="up"</c>.</summary>
    public string? Up { get; init; }

    /// <summary>A body that is not JSON (the certificate chain), with its content type.</summary>
    public string? Text { get; init; }
    public string? ContentType { get; init; }
}

/// <summary>
/// The ACME server's accounts, orders, authorizations, challenges and certificates (RFC 8555 section 7). Every
/// method takes a request that <see cref="AcmeRequestAuthenticator"/> has verified, and reaches only what belongs
/// to the account that signed it. Certificates are signed by the CA through the RA API; the portal holds no CA key.
/// </summary>
public partial class AcmeService(
    PortalDbContext db,
    AcmeExternalAccountService externalAccounts,
    AcmeHttp01Validator http01,
    CatalogService catalog,
    IssuancePolicyService policy,
    ExchangePurposeService exchangePurposes,
    CaApiClient ca,
    PortalAuditTrail audit,
    IOptionsMonitor<AcmeOptions> options,
    ILogger<AcmeService> logger)
{
    public const string Http01 = "http-01";
    public const string CertificateChainContentType = "application/pem-certificate-chain";

    private static readonly TimeSpan StaleValidation = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan StaleFinalization = TimeSpan.FromMinutes(5);

    // ── Accounts ─────────────────────────────────────────────────────────────────

    /// <summary>newAccount (RFC 8555 section 7.3): finds the account for the signing key or creates one.</summary>
    public async Task<AcmeResponse> NewAccountAsync(AcmeRequest request, AcmeUrls urls, CancellationToken ct = default)
    {
        var payload = request.Payload ?? throw AcmeProblem.Malformed("newAccount needs a payload.");

        var existing = await db.AcmeAccounts.AsNoTracking()
            .FirstOrDefaultAsync(a => a.KeyThumbprint == request.Key.Thumbprint, ct);
        if (existing is not null)
            return ExistingAccount(existing, urls);

        if (Flag(payload, "onlyReturnExisting"))
            throw new AcmeProblemException("accountDoesNotExist", "No account exists for this key.");

        var contacts = ReadContacts(payload);

        AcmeExternalAccountKey? credential = null;
        string? bindingJson = null;
        if (payload.TryGetProperty("externalAccountBinding", out var binding))
        {
            credential = await externalAccounts.VerifyBindingAsync(binding, request.Key, urls.NewAccount, ct);
            bindingJson = binding.GetRawText();
        }
        else if (options.CurrentValue.RequireExternalAccountBinding)
        {
            throw new AcmeProblemException("externalAccountRequired",
                "This server only creates accounts bound to a portal account. Ask the registration authority for an "
                + "external account key and send it as externalAccountBinding.", StatusCodes.Status403Forbidden);
        }

        var account = new AcmeAccount
        {
            Id = Guid.NewGuid(),
            KeyThumbprint = request.Key.Thumbprint,
            KeyJson = request.Key.CanonicalJson,
            Status = AcmeAccountStatus.Valid,
            ContactsJson = contacts.Count == 0 ? null : JsonSerializer.Serialize(contacts),
            TermsOfServiceAgreed = Flag(payload, "termsOfServiceAgreed"),
            ExternalAccountKeyId = credential?.Id,
            ExternalAccountBindingJson = bindingJson,
            UserId = credential?.UserId,
            OrganizationId = credential?.OrganizationId,
            CreatedAt = DateTime.UtcNow,
        };

        await using (var tx = await db.Database.BeginTransactionAsync(ct))
        {
            if (credential is not null)
            {
                // A credential binds one account: whoever marks it bound first wins, and its MAC key is erased.
                var now = DateTime.UtcNow;
                var bound = await db.AcmeExternalAccountKeys
                    .Where(k => k.Id == credential.Id && k.BoundAt == null && k.RevokedAt == null && k.ExpiresAt > now)
                    .ExecuteUpdateAsync(set => set
                        .SetProperty(k => k.BoundAt, now)
                        .SetProperty(k => k.ProtectedMacKey, (string?)null), ct);
                if (bound != 1)
                    throw AcmeProblem.Unauthorized("The external account binding was not accepted: the key was already used.");
            }

            db.AcmeAccounts.Add(account);
            try
            {
                await db.SaveChangesAsync(ct);
            }
            catch (DbUpdateException)
            {
                // Another request created the account for this key first: answer as for an existing account.
                await tx.RollbackAsync(ct);
                db.ChangeTracker.Clear();
                var winner = await db.AcmeAccounts.AsNoTracking()
                    .FirstOrDefaultAsync(a => a.KeyThumbprint == request.Key.Thumbprint, ct);
                if (winner is null) throw;
                return ExistingAccount(winner, urls);
            }
            await tx.CommitAsync(ct);
        }

        await audit.RecordAsync($"acme:{account.Id:N}", PortalAuditActions.AcmeAccountCreated,
            await EmailOfAsync(account.UserId, ct),
            $"ACME account {account.Id:N} created (key {account.KeyThumbprint})"
            + (credential is null ? " without an external account binding." : $", bound with external account key {credential.KeyId}."));

        return new AcmeResponse(StatusCodes.Status201Created, AccountJson(account, urls)) { Location = urls.Account(account.Id) };
    }

    private static AcmeResponse ExistingAccount(AcmeAccount account, AcmeUrls urls)
    {
        if (account.Status != AcmeAccountStatus.Valid)
            throw AcmeProblem.Unauthorized($"The account for this key is {account.Status.ToString().ToLowerInvariant()}.");
        return new AcmeResponse(StatusCodes.Status200OK, AccountJson(account, urls)) { Location = urls.Account(account.Id) };
    }

    /// <summary>The account resource: POST-as-GET reads it; a payload updates contacts or deactivates it.</summary>
    public async Task<AcmeResponse> AccountAsync(AcmeRequest request, Guid id, AcmeUrls urls, CancellationToken ct = default)
    {
        var account = OwnAccount(request, id);
        if (request.Payload is { } payload)
        {
            if (payload.TryGetProperty("contact", out _))
            {
                var contacts = ReadContacts(payload);
                account.ContactsJson = contacts.Count == 0 ? null : JsonSerializer.Serialize(contacts);
            }

            var deactivate = false;
            if (payload.TryGetProperty("status", out var status))
            {
                if (status.ValueKind != JsonValueKind.String || status.GetString() != "deactivated")
                    throw AcmeProblem.Malformed("The only status a client can set on an account is \"deactivated\".");
                deactivate = true;
                account.Status = AcmeAccountStatus.Deactivated;
                account.DeactivatedAt = DateTime.UtcNow;
            }

            await db.SaveChangesAsync(ct);
            if (deactivate)
                await audit.RecordAsync($"acme:{account.Id:N}", PortalAuditActions.AcmeAccountDeactivated,
                    await EmailOfAsync(account.UserId, ct), $"ACME account {account.Id:N} deactivated by its key holder.");
        }
        return new AcmeResponse(StatusCodes.Status200OK, AccountJson(account, urls));
    }

    /// <summary>The account's orders list (RFC 8555 section 7.1.2.1), newest first.</summary>
    public async Task<AcmeResponse> AccountOrdersAsync(AcmeRequest request, Guid id, AcmeUrls urls, CancellationToken ct = default)
    {
        var account = OwnAccount(request, id);
        RequirePostAsGet(request);
        var orders = await db.AcmeOrders.AsNoTracking()
            .Where(o => o.AccountId == account.Id)
            .OrderByDescending(o => o.CreatedAt)
            .Select(o => o.Id)
            .Take(500)
            .ToListAsync(ct);
        return new AcmeResponse(StatusCodes.Status200OK, new JsonObject
        {
            ["orders"] = new JsonArray(orders.Select(o => (JsonNode)urls.Order(o)!).ToArray()),
        });
    }

    // An account URL other than the signer's own answers as if it did not exist.
    private static AcmeAccount OwnAccount(AcmeRequest request, Guid id)
    {
        var account = request.RequireAccount();
        return account.Id == id ? account : throw AcmeProblem.NotFound("account");
    }

    // ── Orders ───────────────────────────────────────────────────────────────────

    /// <summary>newOrder (RFC 8555 section 7.4) for DNS names, each with one authorization and an http-01 challenge.</summary>
    public async Task<AcmeResponse> NewOrderAsync(AcmeRequest request, AcmeUrls urls, CancellationToken ct = default)
    {
        var account = request.RequireAccount();
        var payload = request.Payload ?? throw AcmeProblem.Malformed("newOrder needs a payload.");
        var settings = options.CurrentValue;

        if (payload.TryGetProperty("notBefore", out _) || payload.TryGetProperty("notAfter", out _))
            throw AcmeProblem.Malformed("This server sets the validity period from the certificate profile; "
                + "leave notBefore and notAfter out of the order.");

        var names = ReadIdentifiers(payload, settings.MaxIdentifiersPerOrder);

        var scope = await ResolveScopeAsync(account, ct);
        var outOfScope = names.Where(n => !scope.Allows(n)).ToList();
        if (outOfScope.Count > 0)
        {
            var problem = new AcmeProblemException("rejectedIdentifier",
                "The portal account behind this ACME account may not request: " + string.Join(", ", outOfScope),
                StatusCodes.Status403Forbidden);
            problem.Subproblems.AddRange(outOfScope.Select(n =>
                (n, "rejectedIdentifier", "Not within the domains validated for the organization.")));
            throw problem;
        }

        var (trustDomain, profile) = await ResolveIssuanceAsync(account, settings, ct);
        var sans = names.Select(n => new ApiSanEntry { Type = "Dns", Value = n }).ToList();
        // There is no CSR yet. CheckCsr takes one at finalize only when its subject is empty or is one of these names,
        // so the subject never says more than the names do: as good as empty here.
        var decision = policy.Evaluate(profile, sans, await IsAuthorizedForTrustDomainAsync(account, scope, trustDomain.Id!, ct),
            subjectCommonNameOnly: null, subjectIsEmpty: true);
        if (decision.Kind != PolicyDecisionKind.AutoIssue || decision.ValidationMethod != Http01)
        {
            await RecordRefusalAsync(account, $"A new ACME order for {string.Join(", ", names)} was not taken: {decision.Reason}", ct);
            throw new AcmeProblemException("rejectedIdentifier",
                "A certificate for these names is not issued through ACME: a person has to review it. "
                + "Ask for it on the registration authority's portal.", StatusCodes.Status403Forbidden);
        }

        var now = DateTime.UtcNow;
        var open = await db.AcmeOrders.CountAsync(o => o.AccountId == account.Id
            && (o.Status == AcmeOrderStatus.Pending || o.Status == AcmeOrderStatus.Ready
                || o.Status == AcmeOrderStatus.Processing) && o.ExpiresAt > now, ct);
        if (open >= settings.MaxOpenOrdersPerAccount)
        {
            var limited = new AcmeProblemException("rateLimited",
                $"This account already has {open} unfinished orders; finish them or let them expire.",
                StatusCodes.Status429TooManyRequests);
            limited.Headers["Retry-After"] = "3600";
            throw limited;
        }

        var expires = now.AddHours(Math.Max(1, settings.OrderLifetimeHours));
        var order = new AcmeOrder
        {
            Id = Guid.NewGuid(),
            AccountId = account.Id,
            Status = AcmeOrderStatus.Pending,
            IdentifiersJson = JsonSerializer.Serialize(names),
            TrustDomainId = trustDomain.Id,
            ProfileId = profile.Id,
            ProfileName = profile.Name,
            TrustDomainName = trustDomain.Name,
            CreatedAt = now,
            ExpiresAt = expires,
        };
        foreach (var name in names)
        {
            order.Authorizations.Add(new AcmeAuthorization
            {
                Id = Guid.NewGuid(),
                Identifier = name,
                Status = AcmeAuthorizationStatus.Pending,
                ExpiresAt = expires,
                Challenges =
                {
                    new AcmeChallenge
                    {
                        Id = Guid.NewGuid(),
                        Type = Http01,
                        Token = AcmeBase64Url.Encode(RandomNumberGenerator.GetBytes(32)),
                        Status = AcmeChallengeStatus.Pending,
                    },
                },
            });
        }
        db.AcmeOrders.Add(order);
        await db.SaveChangesAsync(ct);

        return new AcmeResponse(StatusCodes.Status201Created, OrderJson(order, urls)) { Location = urls.Order(order.Id) };
    }

    /// <summary>The order resource (POST-as-GET).</summary>
    public async Task<AcmeResponse> OrderAsync(AcmeRequest request, Guid id, AcmeUrls urls, CancellationToken ct = default)
    {
        var account = request.RequireAccount();
        RequirePostAsGet(request);
        var order = await LoadOrderAsync(account.Id, id, ct) ?? throw AcmeProblem.NotFound("order");
        return new AcmeResponse(StatusCodes.Status200OK, OrderJson(order, urls));
    }

    /// <summary>
    /// finalize (RFC 8555 section 7.4): checks the CSR against the order, then has the CA issue with the order's
    /// names as the validated identifiers. A CSR that does not fit leaves the order ready for another try.
    /// </summary>
    public async Task<AcmeResponse> FinalizeAsync(AcmeRequest request, Guid id, AcmeUrls urls, CancellationToken ct = default)
    {
        var account = request.RequireAccount();
        var payload = request.Payload ?? throw AcmeProblem.Malformed("finalize needs a payload with a csr.");
        var order = await LoadOrderAsync(account.Id, id, ct) ?? throw AcmeProblem.NotFound("order");
        if (order.Status != AcmeOrderStatus.Ready)
            throw NotReady(order);

        // The portal account may have lost its standing since the order was placed.
        var names = Identifiers(order);
        var scope = await ResolveScopeAsync(account, ct);
        if (names.FirstOrDefault(n => !scope.Allows(n)) is { } refused)
            throw AcmeProblem.Unauthorized($"The portal account behind this ACME account may no longer request {refused}.");

        if (!payload.TryGetProperty("csr", out var csrElement) || csrElement.ValueKind != JsonValueKind.String
            || !AcmeBase64Url.TryDecode(csrElement.GetString(), out var csrDer) || csrDer.Length == 0)
            throw AcmeProblem.Malformed("finalize needs \"csr\": the DER CSR, base64url without padding.");
        var csrPem = CheckCsr(csrDer, names, request.Key);

        var started = DateTime.UtcNow;
        var claimed = await db.AcmeOrders
            .Where(o => o.Id == order.Id && o.Status == AcmeOrderStatus.Ready && o.ExpiresAt > started)
            .ExecuteUpdateAsync(set => set
                .SetProperty(o => o.Status, AcmeOrderStatus.Processing)
                .SetProperty(o => o.ProcessingStartedAt, started), ct);
        if (claimed != 1)
            throw NotReady(await LoadOrderAsync(account.Id, id, ct) ?? order);

        IssuanceApiResult? result = null;   // stays null when the CA could not be asked
        try
        {
            result = await ca.IssueAsync(new IssuanceApiRequest
            {
                CsrPem = csrPem,
                // An order from before ids whose names the CA no longer has holds no id, and the CA refuses it.
                ProfileId = order.ProfileId,
                TrustDomainId = order.TrustDomainId,
                Route = IssuanceApiRoutes.Acme,
                RequesterRef = account.UserId is null ? $"acme:{account.Id:N}" : $"acme:{account.Id:N};user:{account.UserId}",
                RaApprovalRef = null,
                ValidatedIdentifiers = [.. names],
                RequestedSans = names.Select(n => new ApiSanEntry { Type = "Dns", Value = n }).ToList(),
                AuthorizedExchangePurposes = (await exchangePurposes.AuthorizedCodesAsync(scope.OrganizationId, ct))
                    .Order(StringComparer.Ordinal).ToList(),
                OrganizationId = await db.OrganizationPublicIdAsync(scope.OrganizationId, ct),
            }, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            logger.LogError(ex, "CA issuance call failed for ACME order {OrderId}", order.Id);
        }

        if (result is { Success: true, CertificatePem.Length: > 0 })
        {
            var chain = result.CertificatePem.Trim() + "\n" + IssuersWithoutRoot(result.ChainPem);
            var issuedAt = DateTime.UtcNow;
            await db.AcmeOrders.Where(o => o.Id == order.Id && o.Status == AcmeOrderStatus.Processing)
                .ExecuteUpdateAsync(set => set
                    .SetProperty(o => o.Status, AcmeOrderStatus.Valid)
                    .SetProperty(o => o.CertificatePem, chain)
                    .SetProperty(o => o.SerialNumber, result.SerialNumber)
                    .SetProperty(o => o.IssuedAt, issuedAt), ct);
            await audit.RecordAsync($"acme:{account.Id:N}", PortalAuditActions.AcmeCertificateIssued,
                await EmailOfAsync(account.UserId, ct),
                $"ACME order {order.Id:N}: certificate {result.SerialNumber} issued for {string.Join(", ", names)} "
                + $"with profile '{order.ProfileName}' under '{order.TrustDomainName}'.");
        }
        else
        {
            var error = WhatTheClientIsTold(result).ToJsonString();
            await db.AcmeOrders.Where(o => o.Id == order.Id && o.Status == AcmeOrderStatus.Processing)
                .ExecuteUpdateAsync(set => set
                    .SetProperty(o => o.Status, AcmeOrderStatus.Invalid)
                    .SetProperty(o => o.ErrorJson, error), ct);
            await RecordRefusalAsync(account,
                $"ACME order {order.Id:N} for {string.Join(", ", names)} was not issued with profile '{order.ProfileName}' under "
                + $"'{order.TrustDomainName}': " + result switch
                {
                    null => "the CA could not be asked; the portal's log says why.",
                    { Success: true } => "the CA returned no certificate.",
                    _ => result.Error ?? "the CA gave no reason.",
                }, ct);
        }

        var finished = await LoadOrderAsync(account.Id, id, ct) ?? throw AcmeProblem.NotFound("order");
        return new AcmeResponse(StatusCodes.Status200OK, OrderJson(finished, urls)) { Location = urls.Order(order.Id) };
    }

    /// <summary>
    /// The problem an order the CA did not issue carries: a fixed sentence for each kind of refusal. The CA's own
    /// words are never passed on: they can name its CAs, its files and its settings. A kind this portal does not
    /// know, and none, is the CA's own trouble as far as the client is concerned.
    /// </summary>
    private static JsonObject WhatTheClientIsTold(IssuanceApiResult? result) => (result is { Success: false } ? result.RefusalKind : null) switch
    {
        IssuanceRefusals.Key => AcmeProblem.Json("badCSR", "The certificate authority does not accept the key in the CSR. "
            + "Place a new order and finalize it with a key of another type or size."),
        IssuanceRefusals.Csr => AcmeProblem.Json("badCSR", "The certificate authority does not accept the CSR. "
            + "Place a new order and finalize it with a CSR whose subject is empty or one of the order's names."),
        IssuanceRefusals.Names => AcmeProblem.Json("rejectedIdentifier", "The certificate authority does not issue a certificate for these names."),
        IssuanceRefusals.Policy => AcmeProblem.Json("unauthorized", "The certificate authority does not allow this certificate to be issued "
            + "through ACME. The registration authority's staff can say why."),
        _ => AcmeProblem.Json("serverInternal", "The certificate authority could not issue the certificate. "
            + "Place a new order later; if that fails too, ask the registration authority's staff."),
    };

    /// <summary>Puts what the client is not told where staff find it: the log and the audit trail.</summary>
    private async Task RecordRefusalAsync(AcmeAccount account, string detail, CancellationToken ct)
    {
        logger.LogWarning("ACME account {AccountId}: {Detail}", account.Id, detail);
        var actor = $"acme:{account.Id:N}";
        var since = DateTime.UtcNow.AddHours(-1);
        var recorded = await db.AuditEvents.CountAsync(e => e.Actor == actor
            && e.Action == PortalAuditActions.AcmeCertificateRefused && e.OccurredAt > since, ct);
        // A refused order costs the account nothing, so it can be repeated without end: the trail takes so many an hour.
        if (recorded >= options.CurrentValue.MaxRefusalRecordsPerAccountPerHour) return;
        await audit.RecordAsync(actor, PortalAuditActions.AcmeCertificateRefused,
            await EmailOfAsync(account.UserId, ct), detail, succeeded: false);
    }

    /// <summary>The certificate of a valid order, followed by its issuing CA certificates, as PEM (POST-as-GET).</summary>
    public async Task<AcmeResponse> CertificateAsync(AcmeRequest request, Guid id, CancellationToken ct = default)
    {
        var account = request.RequireAccount();
        RequirePostAsGet(request);
        var pem = await db.AcmeOrders.AsNoTracking()
            .Where(o => o.Id == id && o.AccountId == account.Id && o.Status == AcmeOrderStatus.Valid)
            .Select(o => o.CertificatePem)
            .FirstOrDefaultAsync(ct);
        if (string.IsNullOrEmpty(pem))
            throw AcmeProblem.NotFound("certificate");
        return new AcmeResponse(StatusCodes.Status200OK) { Text = pem, ContentType = CertificateChainContentType };
    }

    // ── Authorizations and challenges ────────────────────────────────────────────

    /// <summary>The authorization resource (POST-as-GET).</summary>
    public async Task<AcmeResponse> AuthorizationAsync(AcmeRequest request, Guid id, AcmeUrls urls, CancellationToken ct = default)
    {
        var account = request.RequireAccount();
        if (!request.IsPostAsGet)
            throw AcmeProblem.Malformed("Deactivating an authorization is not supported; fetch it with POST-as-GET.");
        var orderId = await db.AcmeAuthorizations.AsNoTracking()
            .Where(a => a.Id == id && a.Order.AccountId == account.Id)
            .Select(a => (Guid?)a.OrderId)
            .FirstOrDefaultAsync(ct) ?? throw AcmeProblem.NotFound("authorization");
        var order = await LoadOrderAsync(account.Id, orderId, ct) ?? throw AcmeProblem.NotFound("authorization");
        return new AcmeResponse(StatusCodes.Status200OK, AuthorizationJson(order.Authorizations.Single(a => a.Id == id), urls));
    }

    /// <summary>
    /// The challenge resource. POST-as-GET reads it. A payload (<c>{}</c>) says the client is ready: the server
    /// fetches the http-01 response before answering, and the challenge, its authorization and the order move to
    /// their next states (RFC 8555 section 7.1.6).
    /// </summary>
    public async Task<AcmeResponse> ChallengeAsync(AcmeRequest request, Guid id, AcmeUrls urls, CancellationToken ct = default)
    {
        var account = request.RequireAccount();
        var found = await db.AcmeChallenges.AsNoTracking()
            .Where(c => c.Id == id && c.Authorization.Order.AccountId == account.Id)
            .Select(c => new { c.Authorization.OrderId, c.AuthorizationId })
            .FirstOrDefaultAsync(ct) ?? throw AcmeProblem.NotFound("challenge");

        var order = await LoadOrderAsync(account.Id, found.OrderId, ct) ?? throw AcmeProblem.NotFound("challenge");
        var authorization = order.Authorizations.Single(a => a.Id == found.AuthorizationId);
        var challenge = authorization.Challenges.Single(c => c.Id == id);

        if (!request.IsPostAsGet && order.Status == AcmeOrderStatus.Pending
            && authorization.Status == AcmeAuthorizationStatus.Pending && challenge.Status == AcmeChallengeStatus.Pending)
        {
            var started = DateTime.UtcNow;
            var claimed = await db.AcmeChallenges
                .Where(c => c.Id == id && c.Status == AcmeChallengeStatus.Pending)
                .ExecuteUpdateAsync(set => set
                    .SetProperty(c => c.Status, AcmeChallengeStatus.Processing)
                    .SetProperty(c => c.ProcessingStartedAt, started), ct);
            if (claimed == 1)
            {
                var result = await http01.ValidateAsync(
                    authorization.Identifier, challenge.Token, $"{challenge.Token}.{account.KeyThumbprint}", ct);
                await RecordValidationAsync(order.Id, authorization.Id, challenge.Id, result, ct);
            }

            order = await LoadOrderAsync(account.Id, found.OrderId, ct) ?? throw AcmeProblem.NotFound("challenge");
            authorization = order.Authorizations.Single(a => a.Id == found.AuthorizationId);
            challenge = authorization.Challenges.Single(c => c.Id == id);
        }

        return new AcmeResponse(StatusCodes.Status200OK, ChallengeJson(challenge, urls)) { Up = urls.Authorization(authorization.Id) };
    }

    private async Task RecordValidationAsync(
        Guid orderId, Guid authorizationId, Guid challengeId, AcmeValidationResult result, CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        if (result.Valid)
        {
            await db.AcmeChallenges.Where(c => c.Id == challengeId && c.Status == AcmeChallengeStatus.Processing)
                .ExecuteUpdateAsync(set => set
                    .SetProperty(c => c.Status, AcmeChallengeStatus.Valid)
                    .SetProperty(c => c.ValidatedAt, now), ct);
            await db.AcmeAuthorizations.Where(a => a.Id == authorizationId && a.Status == AcmeAuthorizationStatus.Pending)
                .ExecuteUpdateAsync(set => set.SetProperty(a => a.Status, AcmeAuthorizationStatus.Valid), ct);
            await PromoteWhenAuthorizedAsync(orderId, ct);
            return;
        }

        var error = AcmeProblem.Json(result.ErrorType ?? "unauthorized", result.Detail ?? "Validation failed.").ToJsonString();
        await db.AcmeChallenges.Where(c => c.Id == challengeId && c.Status == AcmeChallengeStatus.Processing)
            .ExecuteUpdateAsync(set => set
                .SetProperty(c => c.Status, AcmeChallengeStatus.Invalid)
                .SetProperty(c => c.ErrorJson, error), ct);
        await db.AcmeAuthorizations.Where(a => a.Id == authorizationId && a.Status == AcmeAuthorizationStatus.Pending)
            .ExecuteUpdateAsync(set => set.SetProperty(a => a.Status, AcmeAuthorizationStatus.Invalid), ct);
        await db.AcmeOrders.Where(o => o.Id == orderId && o.Status == AcmeOrderStatus.Pending)
            .ExecuteUpdateAsync(set => set
                .SetProperty(o => o.Status, AcmeOrderStatus.Invalid)
                .SetProperty(o => o.ErrorJson, error), ct);
    }

    // A pending order becomes ready once none of its authorizations is anything but valid. Run after this
    // request's own authorization is saved, so of two that finish together the later one sees both.
    private async Task<bool> PromoteWhenAuthorizedAsync(Guid orderId, CancellationToken ct) =>
        await db.AcmeOrders
            .Where(o => o.Id == orderId && o.Status == AcmeOrderStatus.Pending
                && !o.Authorizations.Any(a => a.Status != AcmeAuthorizationStatus.Valid))
            .ExecuteUpdateAsync(set => set.SetProperty(o => o.Status, AcmeOrderStatus.Ready), ct) == 1;

    /// <summary>
    /// Loads one of the account's orders with its authorizations and challenges, first moving along anything that
    /// time has decided: an expired order, a validation or finalization that never finished.
    /// </summary>
    private async Task<AcmeOrder?> LoadOrderAsync(Guid accountId, Guid orderId, CancellationToken ct)
    {
        var order = await Query();
        if (order is null)
            return null;

        var now = DateTime.UtcNow;
        var changed = false;
        if (order.Status is AcmeOrderStatus.Pending or AcmeOrderStatus.Ready && order.ExpiresAt <= now)
        {
            await db.AcmeOrders
                .Where(o => o.Id == orderId && (o.Status == AcmeOrderStatus.Pending || o.Status == AcmeOrderStatus.Ready))
                .ExecuteUpdateAsync(set => set.SetProperty(o => o.Status, AcmeOrderStatus.Invalid), ct);
            await db.AcmeAuthorizations.Where(a => a.OrderId == orderId && a.Status == AcmeAuthorizationStatus.Pending)
                .ExecuteUpdateAsync(set => set.SetProperty(a => a.Status, AcmeAuthorizationStatus.Expired), ct);
            changed = true;
        }
        else if (order.Status == AcmeOrderStatus.Processing && order.ProcessingStartedAt <= now - StaleFinalization)
        {
            var error = AcmeProblem.Json("serverInternal", "Issuance did not finish. Place a new order.").ToJsonString();
            await db.AcmeOrders.Where(o => o.Id == orderId && o.Status == AcmeOrderStatus.Processing)
                .ExecuteUpdateAsync(set => set
                    .SetProperty(o => o.Status, AcmeOrderStatus.Invalid)
                    .SetProperty(o => o.ErrorJson, error), ct);
            changed = true;
        }
        else if (order.Status == AcmeOrderStatus.Pending)
        {
            // A validation that was cut short can be tried again.
            var cutoff = now - StaleValidation;
            var challengeIds = order.Authorizations.SelectMany(a => a.Challenges)
                .Where(c => c.Status == AcmeChallengeStatus.Processing && c.ProcessingStartedAt <= cutoff)
                .Select(c => c.Id)
                .ToList();
            if (challengeIds.Count > 0)
                changed = await db.AcmeChallenges
                    .Where(c => challengeIds.Contains(c.Id) && c.Status == AcmeChallengeStatus.Processing)
                    .ExecuteUpdateAsync(set => set.SetProperty(c => c.Status, AcmeChallengeStatus.Pending), ct) > 0;
            if (order.Authorizations.All(a => a.Status == AcmeAuthorizationStatus.Valid))
                changed |= await PromoteWhenAuthorizedAsync(orderId, ct);
        }

        return changed ? await Query() : order;

        Task<AcmeOrder?> Query() => db.AcmeOrders.AsNoTracking()
            .Include(o => o.Authorizations).ThenInclude(a => a.Challenges)
            .AsSplitQuery()
            .FirstOrDefaultAsync(o => o.Id == orderId && o.AccountId == accountId, ct);
    }

    // ── What the portal account may request ──────────────────────────────────────

    /// <param name="OrganizationId">The organization the ACME account acts for, if any.</param>
    /// <param name="AllowedDomains">DNS domains the names must fall under; null when there is no such limit.</param>
    private sealed record AccountScope(int? OrganizationId, IReadOnlyList<string>? AllowedDomains)
    {
        public bool Allows(string name) => AllowedDomains is null
            || AllowedDomains.Any(d => name == d || name.EndsWith("." + d, StringComparison.Ordinal));
    }

    /// <summary>
    /// What the portal account behind an ACME account may request, read fresh each time so that revoking the
    /// credential, removing the person from the organization or disabling the organization takes effect at once.
    /// </summary>
    private async Task<AccountScope> ResolveScopeAsync(AcmeAccount account, CancellationToken ct)
    {
        if (account.ExternalAccountKeyId is null)
        {
            if (options.CurrentValue.RequireExternalAccountBinding)
                throw AcmeProblem.Unauthorized("This ACME account is not bound to a portal account. "
                    + "Create a new account with an external account binding.");
            return new AccountScope(null, null);
        }

        var credential = await db.AcmeExternalAccountKeys.AsNoTracking()
            .FirstOrDefaultAsync(k => k.Id == account.ExternalAccountKeyId, ct);
        if (credential is null || credential.RevokedAt is not null)
            throw AcmeProblem.Unauthorized("The external account key this ACME account was bound with has been revoked.");

        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == credential.UserId, ct);
        if (user is null || !user.EmailConfirmed)
            throw AcmeProblem.Unauthorized("The portal account behind this ACME account is no longer active.");

        if (credential.OrganizationId is not { } organizationId)
            return new AccountScope(null, null);

        var organization = await db.Organizations.AsNoTracking().FirstOrDefaultAsync(o => o.Id == organizationId, ct);
        if (organization is null || !organization.Enabled
            || !await db.OrganizationMemberships.AnyAsync(m => m.OrganizationId == organizationId && m.UserId == user.Id, ct))
            throw AcmeProblem.Unauthorized("The portal account behind this ACME account no longer acts for its organization.");

        var domains = SplitList(organization.ValidatedDomains)
            .Select(d => d.ToLowerInvariant().TrimStart('*').Trim('.'))
            .Where(d => d.Length > 0)
            .ToList();
        return new AccountScope(organizationId, domains.Count == 0 ? null : domains);
    }

    // Whether the account's organization (or, for a personal credential, any of the person's organizations) holds
    // the trust domain. As in the request wizard, this informs the policy decision; domain validation is the proof.
    private async Task<bool> IsAuthorizedForTrustDomainAsync(
        AcmeAccount account, AccountScope scope, string trustDomainId, CancellationToken ct)
    {
        if (account.UserId is not { } userId)
            return false;

        var organizations = db.Organizations.AsNoTracking();
        organizations = scope.OrganizationId is { } organizationId
            ? organizations.Where(o => o.Id == organizationId)
            : organizations.Where(o => o.Memberships.Any(m => m.UserId == userId));
        return await organizations.AnyAuthorizedForAsync(trustDomainId, ct);
    }

    private async Task<(CatalogTrustDomain TrustDomain, CatalogProfile Profile)> ResolveIssuanceAsync(
        AcmeAccount account, AcmeOptions settings, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(settings.TrustDomainId) || string.IsNullOrWhiteSpace(settings.ProfileId))
            throw await CannotTakeOrdersAsync("ACME issuance is not configured (Acme:TrustDomainId, Acme:ProfileId).");

        var available = await catalog.GetCatalogAsync(ct);
        if (available.FindById(settings.TrustDomainId.Trim(), settings.ProfileId.Trim()) is not var (trustDomain, profile))
            throw await CannotTakeOrdersAsync(available.IsEmpty
                ? "The portal could not read what the CA offers."
                : $"The CA does not offer the certificate profile ACME is configured to issue with ({settings.ProfileId.Trim()}) "
                  + $"in the trust domain it is configured for ({settings.TrustDomainId.Trim()}).");
        return (trustDomain, profile);

        async Task<AcmeProblemException> CannotTakeOrdersAsync(string why)
        {
            await RecordRefusalAsync(account, $"A new ACME order was not taken: {why}", ct);
            return AcmeProblem.ServerInternal("This server cannot take orders at the moment. "
                + "Try again later; if it goes on, tell the registration authority's staff.");
        }
    }

    // ── Reading requests ─────────────────────────────────────────────────────────

    [GeneratedRegex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")]
    private static partial Regex DnsLabel();

    /// <summary>The order's DNS names: lower case, without duplicates, sorted. Throws for anything not supported.</summary>
    public static List<string> ReadIdentifiers(JsonElement payload, int max)
    {
        if (!payload.TryGetProperty("identifiers", out var identifiers) || identifiers.ValueKind != JsonValueKind.Array
            || identifiers.GetArrayLength() == 0)
            throw AcmeProblem.Malformed("An order needs a non-empty \"identifiers\" array.");
        if (identifiers.GetArrayLength() > max)
            throw AcmeProblem.Malformed($"An order can name at most {max} identifiers.");

        var names = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var identifier in identifiers.EnumerateArray())
        {
            if (identifier.ValueKind != JsonValueKind.Object
                || !identifier.TryGetProperty("type", out var type) || type.ValueKind != JsonValueKind.String
                || !identifier.TryGetProperty("value", out var value) || value.ValueKind != JsonValueKind.String)
                throw AcmeProblem.Malformed("Each identifier needs a \"type\" and a \"value\" string.");
            if (type.GetString() != "dns")
                throw new AcmeProblemException("unsupportedIdentifier",
                    $"Identifiers of type \"{Shorten(type.GetString())}\" are not supported; only \"dns\".");

            var name = value.GetString()!.ToLowerInvariant();
            if (name.StartsWith("*.", StringComparison.Ordinal))
                throw Rejected(name, "Wildcard names are not supported.");
            if (DescribeBadDnsName(name) is { } reason)
                throw Rejected(name, reason);
            names.Add(name);
        }
        return [.. names];

        static AcmeProblemException Rejected(string name, string reason)
        {
            var shown = Shorten(name);
            var problem = new AcmeProblemException("rejectedIdentifier", $"{shown}: {reason}");
            problem.Subproblems.Add((shown, "rejectedIdentifier", reason));
            return problem;
        }
    }

    /// <summary>Why a lower-case name cannot be ordered, or null: a fully qualified host name in ASCII.</summary>
    public static string? DescribeBadDnsName(string name)
    {
        if (name.Length is 0 or > 253)
            return "A DNS name is 1 to 253 characters.";
        var labels = name.Split('.');
        if (labels.Length < 2)
            return "The name must be fully qualified (at least two labels).";
        if (labels.Any(l => !DnsLabel().IsMatch(l)))
            return "Each label is 1 to 63 letters, digits or hyphens and does not begin or end with a hyphen "
                + "(write internationalized names in their xn-- form).";
        if (labels[^1].All(char.IsAsciiDigit))
            return "IP addresses are not DNS names.";
        return null;
    }

    private static string Shorten(string? text) => text is { Length: > 80 } ? text[..80] + "..." : text ?? "";

    private static List<string> ReadContacts(JsonElement payload)
    {
        if (!payload.TryGetProperty("contact", out var contact) || contact.ValueKind == JsonValueKind.Null)
            return [];
        if (contact.ValueKind != JsonValueKind.Array || contact.GetArrayLength() > 10)
            throw new AcmeProblemException("invalidContact", "\"contact\" is an array of at most 10 URLs.");

        var contacts = new List<string>();
        foreach (var entry in contact.EnumerateArray())
        {
            var url = entry.ValueKind == JsonValueKind.String ? entry.GetString()! : "";
            if (!url.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase))
                throw new AcmeProblemException("unsupportedContact", "Only mailto: contacts are supported.");
            var address = url["mailto:".Length..];
            // RFC 8555 section 7.3: one address, no header fields.
            if (url.Length > 320 || address.Contains('?') || address.Contains(',')
                || !System.Net.Mail.MailAddress.TryCreate(address, out var parsed) || parsed.Address != address)
                throw new AcmeProblemException("invalidContact", "A mailto: contact is one plain email address.");
            contacts.Add(url);
        }
        return contacts;
    }

    private static bool Flag(JsonElement payload, string name) =>
        payload.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.True;

    private static void RequirePostAsGet(AcmeRequest request)
    {
        if (!request.IsPostAsGet)
            throw AcmeProblem.Malformed("Fetch this resource with POST-as-GET: an empty payload.");
    }

    private static AcmeProblemException NotReady(AcmeOrder order) => new("orderNotReady",
        $"The order is {order.Status.ToString().ToLowerInvariant()}; it can be finalized only while it is ready.",
        StatusCodes.Status403Forbidden);

    // ── The CSR ──────────────────────────────────────────────────────────────────

    private const string SubjectAltNameOid = "2.5.29.17";
    private const string CommonNameOid = "2.5.4.3";

    /// <summary>
    /// Checks a finalize CSR against the order and returns it as PEM. Its signature must verify; its key must not be
    /// the account key; its subjectAltName must list exactly the order's DNS names and nothing else; and its subject
    /// must be empty or a single common name that is one of those names, because the CA copies the subject as
    /// written. Throws <c>badCSR</c>.
    /// </summary>
    public static string CheckCsr(byte[] der, IReadOnlyCollection<string> orderNames, AcmeJwk accountKey)
    {
        Pkcs10Request csr;
        try
        {
            // Loading verifies the CSR's signature (proof of possession of its key).
            csr = Pkcs10Request.LoadSigningRequest(der, HashAlgorithmName.SHA256,
                CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions, RSASignaturePadding.Pkcs1);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or NotSupportedException)
        {
            throw BadCsr("The CSR could not be read or its signature does not verify.");
        }

        if (csr.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(accountKey.ExportSubjectPublicKeyInfo()))
            throw BadCsr("The CSR uses the account key. A certificate needs its own key.");

        var sanExtensions = csr.CertificateExtensions.Where(e => e.Oid?.Value == SubjectAltNameOid).ToList();
        if (sanExtensions.Count != 1)
            throw BadCsr("The CSR must carry one subjectAltName extension listing the order's names.");

        var csrNames = new HashSet<string>(StringComparer.Ordinal);
        try
        {
            var names = new AsnReader(sanExtensions[0].RawData, AsnEncodingRules.DER).ReadSequence();
            var dnsName = new Asn1Tag(TagClass.ContextSpecific, 2);
            while (names.HasData)
            {
                if (names.PeekTag() != dnsName)
                    throw BadCsr("The CSR's subjectAltName may hold DNS names only.");
                csrNames.Add(names.ReadCharacterString(UniversalTagNumber.IA5String, dnsName).ToLowerInvariant());
            }
        }
        catch (AsnContentException)
        {
            throw BadCsr("The CSR's subjectAltName extension could not be read.");
        }
        if (!csrNames.SetEquals(orderNames))
            throw BadCsr("The CSR's DNS names are not exactly the names in the order.");

        var subject = csr.SubjectName.EnumerateRelativeDistinguishedNames().ToList();
        if (subject.Count > 1 || subject.Any(rdn => rdn.HasMultipleElements
                || rdn.GetSingleElementType().Value != CommonNameOid
                || !orderNames.Contains(rdn.GetSingleElementValue()?.ToLowerInvariant() ?? "")))
            throw BadCsr("The CSR's subject must be empty or a single common name that is one of the order's names.");

        return PemEncoding.WriteString("CERTIFICATE REQUEST", der);
    }

    private static AcmeProblemException BadCsr(string detail) => new("badCSR", detail);

    /// <summary>The issuing CA certificates without any self-signed root: clients already hold their trust anchor.</summary>
    private static string IssuersWithoutRoot(string? chainPem)
    {
        if (string.IsNullOrWhiteSpace(chainPem))
            return "";
        var issuers = new X509Certificate2Collection();
        issuers.ImportFromPem(chainPem);
        var kept = new StringBuilder();
        foreach (var issuer in issuers)
        {
            if (!issuer.SubjectName.RawData.AsSpan().SequenceEqual(issuer.IssuerName.RawData))
                kept.Append(issuer.ExportCertificatePem()).Append('\n');
            issuer.Dispose();
        }
        return kept.ToString();
    }

    // ── Resource objects ─────────────────────────────────────────────────────────

    private static List<string> Identifiers(AcmeOrder order) =>
        JsonSerializer.Deserialize<List<string>>(order.IdentifiersJson) ?? [];

    private static IEnumerable<string> SplitList(string? list) =>
        (list ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private async Task<string?> EmailOfAsync(string? userId, CancellationToken ct) => userId is null
        ? null
        : await db.Users.AsNoTracking().Where(u => u.Id == userId).Select(u => u.Email).FirstOrDefaultAsync(ct);

    private static string Timestamp(DateTime utc) =>
        DateTime.SpecifyKind(utc, DateTimeKind.Utc).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'");

    private static JsonObject AccountJson(AcmeAccount account, AcmeUrls urls)
    {
        var json = new JsonObject
        {
            ["status"] = account.Status.ToString().ToLowerInvariant(),
            ["contact"] = account.ContactsJson is null ? new JsonArray() : JsonNode.Parse(account.ContactsJson),
            ["termsOfServiceAgreed"] = account.TermsOfServiceAgreed,
            ["orders"] = urls.AccountOrders(account.Id),
        };
        if (account.ExternalAccountBindingJson is not null)
            json["externalAccountBinding"] = JsonNode.Parse(account.ExternalAccountBindingJson);
        return json;
    }

    private static JsonObject OrderJson(AcmeOrder order, AcmeUrls urls)
    {
        var json = new JsonObject
        {
            ["status"] = order.Status.ToString().ToLowerInvariant(),
            ["expires"] = Timestamp(order.ExpiresAt),
            ["identifiers"] = new JsonArray(Identifiers(order)
                .Select(n => (JsonNode)new JsonObject { ["type"] = "dns", ["value"] = n }).ToArray()),
            ["authorizations"] = new JsonArray(order.Authorizations.OrderBy(a => a.Identifier, StringComparer.Ordinal)
                .Select(a => (JsonNode)urls.Authorization(a.Id)!).ToArray()),
            ["finalize"] = urls.Finalize(order.Id),
        };
        if (order.ErrorJson is not null)
            json["error"] = JsonNode.Parse(order.ErrorJson);
        if (order.Status == AcmeOrderStatus.Valid)
            json["certificate"] = urls.Certificate(order.Id);
        return json;
    }

    private static JsonObject AuthorizationJson(AcmeAuthorization authorization, AcmeUrls urls) => new()
    {
        ["identifier"] = new JsonObject { ["type"] = "dns", ["value"] = authorization.Identifier },
        ["status"] = authorization.Status.ToString().ToLowerInvariant(),
        ["expires"] = Timestamp(authorization.ExpiresAt),
        ["challenges"] = new JsonArray(authorization.Challenges.Select(c => (JsonNode)ChallengeJson(c, urls)).ToArray()),
    };

    private static JsonObject ChallengeJson(AcmeChallenge challenge, AcmeUrls urls)
    {
        var json = new JsonObject
        {
            ["type"] = challenge.Type,
            ["url"] = urls.Challenge(challenge.Id),
            ["status"] = challenge.Status.ToString().ToLowerInvariant(),
            ["token"] = challenge.Token,
        };
        if (challenge.ValidatedAt is { } validated)
            json["validated"] = Timestamp(validated);
        if (challenge.ErrorJson is not null)
            json["error"] = JsonNode.Parse(challenge.ErrorJson);
        return json;
    }
}
