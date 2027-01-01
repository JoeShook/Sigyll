#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Contracts;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.Acme;

namespace Sigyll.Portal.Integration.Tests.Acme;

/// <summary>
/// The ACME server end to end, driven by <see cref="TestAcmeClient"/>: an order from newAccount to the downloaded
/// certificate, the status each resource moves through, and who may reach and request what.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class AcmeOrderFlowTests(PortalApp app, AcmeHostFixture fixture) : IClassFixture<AcmeHostFixture>
{
    private readonly AcmeHost _host = fixture.Host;

    private static string NewEmail() => $"acme-{Guid.NewGuid():N}@example.test";

    /// <summary>A client whose ACME account is bound to a new portal account.</summary>
    private async Task<(TestAcmeClient Client, string Email)> BoundClientAsync(
        AcmeHost? host = null, AsymmetricAlgorithm? key = null, int? organizationId = null, string? email = null)
    {
        host ??= _host;
        if (email is null)
        {
            email = NewEmail();
            await app.CreateUserAsync(email);
        }
        var credential = await host.CreateCredentialAsync(email, organizationId);
        var client = await host.ClientAsync(key);
        var created = await client.NewAccountAsync(client.ExternalAccountBinding(credential.KeyId, credential.MacKey));
        created.Status.ShouldBe(HttpStatusCode.Created, created.Body);
        return (client, email);
    }

    /// <summary>Serves each authorization's http-01 response and tells the server; every challenge must turn valid.</summary>
    private async Task CompleteChallengesAsync(TestAcmeClient client, AcmeReply order, AcmeHost? host = null)
    {
        foreach (var authorizationUrl in order.Json!["authorizations"]!.AsArray().Select(a => a!.GetValue<string>()))
        {
            var authorization = await client.PostAsync(authorizationUrl, null);
            authorization.Text("status").ShouldBe("pending");
            var challenge = authorization.Json!["challenges"]!.AsArray().Single(c => c!["type"]!.GetValue<string>() == "http-01")!;
            var token = challenge["token"]!.GetValue<string>();
            (host ?? _host).Web.ServeChallenge(authorization.Json["identifier"]!["value"]!.GetValue<string>(), token, client.KeyAuthorization(token));

            var answered = await client.PostAsync(challenge["url"]!.GetValue<string>(), "{}");
            answered.Status.ShouldBe(HttpStatusCode.OK, answered.Body);
            answered.Text("status").ShouldBe("valid", answered.Body);
        }
    }

    [Fact]
    public async Task AnOrder_GoesFromNewAccount_ToADownloadedCertificate()
    {
        var (client, email) = await BoundClientAsync();
        using var _ = client;
        string[] names = ["www.flow.example.org", "api.flow.example.org"];

        // The account can be found again by its key alone.
        var found = await client.NewAccountAsync(onlyReturnExisting: true);
        found.Status.ShouldBe(HttpStatusCode.OK);
        found.Text("status").ShouldBe("valid");
        var account = await client.PostAsync(client.AccountUrl!, null);
        account.Json!["contact"]!.AsArray().Single()!.GetValue<string>().ShouldBe("mailto:ops@example.test");
        account.Json["externalAccountBinding"].ShouldNotBeNull();

        var order = await client.NewOrderAsync(names[0].ToUpperInvariant(), names[1], names[1]);
        order.Status.ShouldBe(HttpStatusCode.Created, order.Body);
        order.Text("status").ShouldBe("pending");
        order.Location.ShouldNotBeNull();
        order.Json!["identifiers"]!.AsArray().Select(i => i!["value"]!.GetValue<string>()).ShouldBe(names.Order());
        order.Json["authorizations"]!.AsArray().Count.ShouldBe(2);
        order.Json["certificate"].ShouldBeNull();

        await CompleteChallengesAsync(client, order);
        _host.Web.Fetched.ShouldContain(u => u.Host == names[0] && u.Port == 80 && u.Scheme == "http"
            && u.AbsolutePath.StartsWith("/.well-known/acme-challenge/"));

        var ready = await client.PostAsync(order.Location, null);
        ready.Text("status").ShouldBe("ready");
        foreach (var authorizationUrl in ready.Json!["authorizations"]!.AsArray())
            (await client.PostAsync(authorizationUrl!.GetValue<string>(), null)).Text("status").ShouldBe("valid");

        using var certificateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var finalized = await client.FinalizeAsync(order.Text("finalize"), TestAcmeClient.Csr(names, $"CN={names[0]}", certificateKey));
        finalized.Status.ShouldBe(HttpStatusCode.OK, finalized.Body);
        finalized.Text("status").ShouldBe("valid");
        finalized.Location.ShouldBe(order.Location);

        // The CA was asked once, with exactly the validated names.
        var asked = _host.Ca.Requests.Last(r => r.RequestedSans.Any(s => s.Value == names[0]));
        asked.ValidatedIdentifiers.Order().ShouldBe(names.Order());
        asked.RequestedSans.ShouldAllBe(s => s.Type == "Dns");
        asked.RequestedSans.Select(s => s.Value).Order().ShouldBe(names.Order());
        (asked.TrustDomainId, asked.ProfileId).ShouldBe((AcmeHost.TrustDomainId, AcmeHost.ServerProfileId));
        asked.RaApprovalRef.ShouldBeNull();
        // It says how it was asked for, who asked, and that no exchange purpose is authorized.
        asked.Route.ShouldBe(IssuanceApiRoutes.Acme);
        asked.RequesterRef.ShouldStartWith("acme:");
        asked.AuthorizedExchangePurposes.ShouldNotBeNull().ShouldBeEmpty();

        var download = await client.PostAsync(finalized.Text("certificate"), null);
        download.Status.ShouldBe(HttpStatusCode.OK);
        download.ContentType.ShouldBe("application/pem-certificate-chain");
        var chain = new X509Certificate2Collection();
        chain.ImportFromPem(download.Body);
        chain.Count.ShouldBe(2);   // the leaf and its issuing CA; the root is left out
        chain[1].Thumbprint.ShouldBe(_host.Ca.Intermediate.Thumbprint);
        var leaf = chain[0];
        leaf.GetECDsaPublicKey()!.ExportSubjectPublicKeyInfo().ShouldBe(certificateKey.ExportSubjectPublicKeyInfo());
        leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single().EnumerateDnsNames().Order().ShouldBe(names.Order());

        using var verifier = new X509Chain();
        verifier.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        verifier.ChainPolicy.CustomTrustStore.Add(_host.Ca.Root);
        verifier.ChainPolicy.ExtraStore.Add(chain[1]);
        verifier.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        verifier.Build(leaf).ShouldBeTrue();

        // A finished order cannot be finalized again, and the orders list names it.
        (await client.FinalizeAsync(order.Text("finalize"), TestAcmeClient.Csr(names))).Problem.ShouldBe("orderNotReady");
        var orders = await client.PostAsync(account.Text("orders"), null);
        orders.Json!["orders"]!.AsArray().Select(o => o!.GetValue<string>()).ShouldContain(order.Location);

        var audit = (await app.AuditEventsAsync(email)).Select(e => e.Action).ToList();
        audit.ShouldContain(PortalAuditActions.AcmeExternalAccountKeyCreated);
        audit.ShouldContain(PortalAuditActions.AcmeAccountCreated);
        audit.ShouldContain(PortalAuditActions.AcmeCertificateIssued);
    }

    [Fact]
    public async Task AnRsaAccount_WithoutABinding_Works_OnlyWhereBindingIsNotRequired()
    {
        await using var relaxed = new AcmeHost(app, options => options.RequireExternalAccountBinding = false);
        using var client = await relaxed.ClientAsync(RSA.Create(2048));
        client.Directory["meta"]!["externalAccountRequired"]!.GetValue<bool>().ShouldBeFalse();

        var created = await client.NewAccountAsync();
        created.Status.ShouldBe(HttpStatusCode.Created, created.Body);

        var order = await client.NewOrderAsync("rsa.example.org");
        order.Status.ShouldBe(HttpStatusCode.Created, order.Body);
        await CompleteChallengesAsync(client, order, relaxed);
        var finalized = await client.FinalizeAsync(order.Text("finalize"), TestAcmeClient.Csr(["rsa.example.org"]));
        finalized.Text("status").ShouldBe("valid", finalized.Body);

        // The same account, on a server that requires binding, may not order.
        var strict = await TestAcmeClient.ConnectAsync(_host.Http(), client.Key);
        strict.AccountUrl = client.AccountUrl;
        var refused = await strict.NewOrderAsync("rsa.example.org");
        refused.Status.ShouldBe(HttpStatusCode.Forbidden);
        refused.Problem.ShouldBe("unauthorized");
    }

    [Fact]
    public async Task AChallengeThatFails_MakesTheAuthorizationAndTheOrderInvalid()
    {
        var (client, _) = await BoundClientAsync();
        using var __ = client;
        var order = await client.NewOrderAsync("wrong.example.org");
        var authorizationUrl = order.Json!["authorizations"]![0]!.GetValue<string>();
        var challenge = (await client.PostAsync(authorizationUrl, null)).Json!["challenges"]![0]!;
        var token = challenge["token"]!.GetValue<string>();

        // Reading the challenge does not start validation.
        (await client.PostAsync(challenge["url"]!.GetValue<string>(), null)).Text("status").ShouldBe("pending");

        // The host serves another account's key authorization.
        _host.Web.ServeChallenge("wrong.example.org", token, $"{token}.not-this-accounts-thumbprint");
        var answered = await client.PostAsync(challenge["url"]!.GetValue<string>(), "{}");
        answered.Status.ShouldBe(HttpStatusCode.OK);
        answered.Text("status").ShouldBe("invalid");
        answered.Json!["error"]!["type"]!.GetValue<string>().ShouldBe("urn:ietf:params:acme:error:unauthorized");
        answered.Headers.GetValues("Link").ShouldContain($"<{authorizationUrl}>;rel=\"up\"");

        (await client.PostAsync(authorizationUrl, null)).Text("status").ShouldBe("invalid");
        var failed = await client.PostAsync(order.Location!, null);
        failed.Text("status").ShouldBe("invalid");
        failed.Json!["error"].ShouldNotBeNull();

        // Serving the right answer afterwards does not revive it.
        _host.Web.ServeChallenge("wrong.example.org", token, client.KeyAuthorization(token));
        (await client.PostAsync(challenge["url"]!.GetValue<string>(), "{}")).Text("status").ShouldBe("invalid");
        var finalize = await client.FinalizeAsync(order.Text("finalize"), TestAcmeClient.Csr(["wrong.example.org"]));
        finalize.Status.ShouldBe(HttpStatusCode.Forbidden);
        finalize.Problem.ShouldBe("orderNotReady");
    }

    [Fact]
    public async Task Finalize_NeedsAReadyOrder_AndACsrThatMatchesIt()
    {
        var (client, _) = await BoundClientAsync();
        using var __ = client;
        string[] names = ["csr.example.org"];
        var order = await client.NewOrderAsync(names);
        var finalizeUrl = order.Text("finalize");

        // Not validated yet.
        var early = await client.FinalizeAsync(finalizeUrl, TestAcmeClient.Csr(names));
        early.Status.ShouldBe(HttpStatusCode.Forbidden);
        early.Problem.ShouldBe("orderNotReady");
        _host.Ca.Requests.ShouldNotContain(r => r.RequestedSans.Any(s => s.Value == names[0]));

        await CompleteChallengesAsync(client, order);

        // A name the order does not have, a missing name, a non-DNS name, a subject the CA would copy, the account
        // key, a broken signature, and no CSR at all.
        var rejected = new List<AcmeReply>
        {
            await client.FinalizeAsync(finalizeUrl, TestAcmeClient.Csr(["csr.example.org", "extra.example.org"])),
            await client.FinalizeAsync(finalizeUrl, TestAcmeClient.Csr(["other.example.org"])),
            await client.FinalizeAsync(finalizeUrl, TestAcmeClient.Csr(names, moreNames: san => san.AddEmailAddress("a@example.org"))),
            await client.FinalizeAsync(finalizeUrl, TestAcmeClient.Csr(names, moreNames: san => san.AddIpAddress(IPAddress.Loopback))),
            // So no ACME certificate carries an exchange purpose, and withdrawing one has none to find.
            await client.FinalizeAsync(finalizeUrl, TestAcmeClient.Csr(names, moreNames: san => san.AddUri(new Uri("https://fhir.example.org/T-TRTMNT")))),
            await client.FinalizeAsync(finalizeUrl, TestAcmeClient.Csr(names, "CN=csr.example.org, O=Somebody Else")),
            await client.FinalizeAsync(finalizeUrl, TestAcmeClient.Csr(names, "CN=unrelated.example.org")),
            await client.FinalizeAsync(finalizeUrl, TestAcmeClient.Csr(names, key: (ECDsa)client.Key)),
        };
        var broken = TestAcmeClient.Csr(names);
        broken[^1] ^= 1;
        rejected.Add(await client.FinalizeAsync(finalizeUrl, broken));
        foreach (var reply in rejected)
        {
            reply.Status.ShouldBe(HttpStatusCode.BadRequest, reply.Body);
            reply.Problem.ShouldBe("badCSR", reply.Body);
        }
        (await client.PostAsync(finalizeUrl, "{}")).Problem.ShouldBe("malformed");
        _host.Ca.Requests.ShouldNotContain(r => r.RequestedSans.Any(s => s.Value == names[0]));

        // The order is still ready, and a fitting CSR with an empty subject is issued.
        (await client.PostAsync(order.Location!, null)).Text("status").ShouldBe("ready");
        (await client.FinalizeAsync(finalizeUrl, TestAcmeClient.Csr(names))).Text("status").ShouldBe("valid");
    }

    /// <summary>
    /// The client gets one fixed sentence for each kind of refusal. The CA's own words, which name what is inside it,
    /// go to the audit trail and the log.
    /// </summary>
    [Theory]
    [InlineData(IssuanceRefusals.Key, "badCSR", "The certificate authority does not accept the key in the CSR. Place a new order and finalize it with a key of another type or size.")]
    [InlineData(IssuanceRefusals.Csr, "badCSR", "The certificate authority does not accept the CSR. Place a new order and finalize it with a CSR whose subject is empty or one of the order's names.")]
    [InlineData(IssuanceRefusals.Names, "rejectedIdentifier", "The certificate authority does not issue a certificate for these names.")]
    [InlineData(IssuanceRefusals.Policy, "unauthorized", "The certificate authority does not allow this certificate to be issued through ACME. The registration authority's staff can say why.")]
    [InlineData(null, "serverInternal", "The certificate authority could not issue the certificate. Place a new order later; if that fails too, ask the registration authority's staff.")]
    [InlineData("a kind from a newer CA", "serverInternal", "The certificate authority could not issue the certificate. Place a new order later; if that fails too, ask the registration authority's staff.")]
    public async Task WhenTheCaRefuses_TheClientIsToldTheKind_AndTheCasWordsGoToTheAuditTrail(string? kind, string problem, string sentence)
    {
        await using var host = new AcmeHost(app);
        var (client, email) = await BoundClientAsync(host);
        using var __ = client;
        var order = await client.NewOrderAsync("refused.example.org");
        await CompleteChallengesAsync(client, order, host);

        const string inside = "CDP cannot be published to C:\\publish\\internal-ca: access is denied for CA #17 'Payer Root'.";
        (host.Ca.RefuseWith, host.Ca.RefusalKind) = (inside, kind);
        var finalized = await client.FinalizeAsync(order.Text("finalize"), TestAcmeClient.Csr(["refused.example.org"]));
        finalized.Status.ShouldBe(HttpStatusCode.OK);
        finalized.Text("status").ShouldBe("invalid");
        finalized.Json!["error"]!["type"]!.GetValue<string>().ShouldBe($"urn:ietf:params:acme:error:{problem}");
        finalized.Json["error"]!["detail"]!.GetValue<string>().ShouldBe(sentence);
        finalized.Json["certificate"].ShouldBeNull();
        (await client.PostAsync(order.Location!, null)).Body.ShouldNotContain("Payer Root");
        (await client.PostAsync(order.Location!.Replace("/order/", "/cert/"), null)).Status.ShouldBe(HttpStatusCode.NotFound);

        var refused = (await app.AuditEventsAsync(email)).Single(e => e.Action == PortalAuditActions.AcmeCertificateRefused);
        refused.Succeeded.ShouldBeFalse();
        refused.Detail!.ShouldContain(inside);
        refused.Detail!.ShouldContain("refused.example.org");
    }

    [Fact]
    public async Task WhenTheCaCannotBeReached_TheClientIsNotToldWhereItIs()
    {
        await using var host = new AcmeHost(app);
        var (client, email) = await BoundClientAsync(host);
        using var __ = client;
        var order = await client.NewOrderAsync("unreached.example.org");
        await CompleteChallengesAsync(client, order, host);

        host.Ca.Unreachable = true;
        var finalized = await client.FinalizeAsync(order.Text("finalize"), TestAcmeClient.Csr(["unreached.example.org"]));
        finalized.Text("status").ShouldBe("invalid");
        finalized.Json!["error"]!["type"]!.GetValue<string>().ShouldBe("urn:ietf:params:acme:error:serverInternal");
        finalized.Body.ShouldNotContain("ca.internal.example");
        (await app.AuditEventsAsync(email)).ShouldContain(e => e.Action == PortalAuditActions.AcmeCertificateRefused && !e.Succeeded);
    }

    [Fact]
    public async Task AnAccount_ReachesOnlyItsOwnOrdersAuthorizationsChallengesAndCertificates()
    {
        var (owner, _) = await BoundClientAsync();
        var (other, _) = await BoundClientAsync();
        using var _1 = owner;
        using var _2 = other;
        string[] names = ["mine.example.org"];

        var order = await owner.NewOrderAsync(names);
        var authorizationUrl = order.Json!["authorizations"]![0]!.GetValue<string>();
        var challengeUrl = (await owner.PostAsync(authorizationUrl, null)).Json!["challenges"]![0]!["url"]!.GetValue<string>();

        // Before validation: the other account can neither read nor answer the challenge.
        foreach (var url in new[] { order.Location!, authorizationUrl, challengeUrl })
        {
            var reply = await other.PostAsync(url, null);
            reply.Status.ShouldBe(HttpStatusCode.NotFound, url);
            reply.Problem.ShouldBe("malformed");
        }
        (await other.PostAsync(challengeUrl, "{}")).Status.ShouldBe(HttpStatusCode.NotFound);
        (await owner.PostAsync(challengeUrl, null)).Text("status").ShouldBe("pending");

        await CompleteChallengesAsync(owner, order);

        // The other account cannot finalize the owner's ready order with its own CSR.
        (await other.FinalizeAsync(order.Text("finalize"), TestAcmeClient.Csr(names))).Status.ShouldBe(HttpStatusCode.NotFound);
        (await owner.PostAsync(order.Location!, null)).Text("status").ShouldBe("ready");

        var finalized = await owner.FinalizeAsync(order.Text("finalize"), TestAcmeClient.Csr(names));
        var certificateUrl = finalized.Text("certificate");
        (await other.PostAsync(certificateUrl, null)).Status.ShouldBe(HttpStatusCode.NotFound);
        (await owner.PostAsync(certificateUrl, null)).Status.ShouldBe(HttpStatusCode.OK);

        // Nor the owner's account, or its list of orders.
        (await other.PostAsync(owner.AccountUrl!, null)).Status.ShouldBe(HttpStatusCode.NotFound);
        (await other.PostAsync(owner.AccountUrl + "/orders", null)).Status.ShouldBe(HttpStatusCode.NotFound);
        (await other.PostAsync(owner.AccountUrl!, """{"status":"deactivated"}""")).Status.ShouldBe(HttpStatusCode.NotFound);
        (await owner.PostAsync(owner.AccountUrl!, null)).Text("status").ShouldBe("valid");
    }

    [Fact]
    public async Task AnOrder_TakesOnlyPlainDnsNames()
    {
        var (client, _) = await BoundClientAsync();
        using var __ = client;

        foreach (var name in new[] { "*.example.org", "localhost", "192.168.1.10", "bad_label.example.org", "-x.example.org", "bücher.example" })
        {
            var reply = await client.NewOrderAsync(name);
            reply.Status.ShouldBe(HttpStatusCode.BadRequest, name);
            reply.Problem.ShouldBe("rejectedIdentifier", name);
        }

        var ip = await client.PostAsync(client.Url("newOrder"), """{"identifiers":[{"type":"ip","value":"192.0.2.1"}]}""");
        ip.Problem.ShouldBe("unsupportedIdentifier");
        (await client.PostAsync(client.Url("newOrder"), """{"identifiers":[]}""")).Problem.ShouldBe("malformed");
        (await client.PostAsync(client.Url("newOrder"),
            """{"identifiers":[{"type":"dns","value":"a.example.org"}],"notAfter":"2030-01-01T00:00:00Z"}""")).Problem.ShouldBe("malformed");
        (await client.PostAsync(client.Url("newOrder"), null)).Problem.ShouldBe("malformed");
    }

    [Fact]
    public async Task AnOrganizationsCredential_OrdersOnlyUnderItsValidatedDomains()
    {
        var email = NewEmail();
        await app.CreateUserAsync(email);
        var organizationId = await _host.CreateOrganizationAsync($"Scoped {Guid.NewGuid():N}", email, "scoped.example.org", "second.example.net");
        var (client, _) = await BoundClientAsync(organizationId: organizationId, email: email);
        using var __ = client;

        var outside = await client.NewOrderAsync("www.scoped.example.org", "www.elsewhere.example.org", "notscoped.example.org");
        outside.Status.ShouldBe(HttpStatusCode.Forbidden);
        outside.Problem.ShouldBe("rejectedIdentifier");
        outside.Json!["subproblems"]!.AsArray().Select(s => s!["identifier"]!["value"]!.GetValue<string>())
            .ShouldBe(["notscoped.example.org", "www.elsewhere.example.org"]);

        var inside = await client.NewOrderAsync("scoped.example.org", "www.scoped.example.org", "a.second.example.net");
        inside.Status.ShouldBe(HttpStatusCode.Created, inside.Body);
        await CompleteChallengesAsync(client, inside);

        // The organization is disabled after validation: the ready order can no longer be finalized.
        await _host.WithDbAsync(db => db.Organizations.Where(o => o.Id == organizationId)
            .ExecuteUpdateAsync(set => set.SetProperty(o => o.Enabled, false)));
        var finalize = await client.FinalizeAsync(inside.Text("finalize"),
            TestAcmeClient.Csr(["scoped.example.org", "www.scoped.example.org", "a.second.example.net"]));
        finalize.Status.ShouldBe(HttpStatusCode.Forbidden);
        finalize.Problem.ShouldBe("unauthorized");
        (await client.NewOrderAsync("scoped.example.org")).Problem.ShouldBe("unauthorized");
    }

    [Fact]
    public async Task RevokingTheCredential_StopsTheAccountBoundWithIt()
    {
        var email = NewEmail();
        await app.CreateUserAsync(email);
        var credential = await _host.CreateCredentialAsync(email);
        using var client = await _host.ClientAsync();
        (await client.NewAccountAsync(client.ExternalAccountBinding(credential.KeyId, credential.MacKey))).Status.ShouldBe(HttpStatusCode.Created);
        var order = await client.NewOrderAsync("revoked.example.org");
        await CompleteChallengesAsync(client, order);

        (await _host.WithServicesAsync(services => services.GetRequiredService<AcmeExternalAccountService>()
            .RevokeAsync(ApiAccess.ApiIssuanceHost.Admin, credential.KeyId))).ShouldBeTrue();

        (await client.FinalizeAsync(order.Text("finalize"), TestAcmeClient.Csr(["revoked.example.org"]))).Problem.ShouldBe("unauthorized");
        (await client.NewOrderAsync("revoked.example.org")).Problem.ShouldBe("unauthorized");
        _host.Ca.Requests.ShouldNotContain(r => r.RequestedSans.Any(s => s.Value == "revoked.example.org"));
        (await app.AuditEventsAsync("admin@example.test")).ShouldContain(e => e.Action == PortalAuditActions.AcmeExternalAccountKeyRevoked);
    }

    [Fact]
    public async Task AProfileThatNeedsRaApproval_IsNotIssuedThroughAcme()
    {
        await using var host = new AcmeHost(app, options => options.ProfileId = AcmeHost.ClientProfileId);
        var (client, _) = await BoundClientAsync(host);
        using var __ = client;

        var order = await client.NewOrderAsync("client.example.org");
        order.Status.ShouldBe(HttpStatusCode.Forbidden);
        order.Problem.ShouldBe("rejectedIdentifier");
        order.Text("detail").ShouldBe(NotAutomatic);
    }

    [Fact]
    public async Task RefusedOrders_AreRecordedOnlySoManyTimesAnHour()
    {
        await using var host = new AcmeHost(app, options =>
        {
            options.ProfileId = AcmeHost.ClientProfileId;
            options.MaxRefusalRecordsPerAccountPerHour = 2;
        });
        var (client, email) = await BoundClientAsync(host);
        using var __ = client;

        for (var i = 0; i < 4; i++)
            (await client.NewOrderAsync($"again{i}.example.org")).Text("detail").ShouldBe(NotAutomatic);

        (await app.AuditEventsAsync(email)).Count(e => e.Action == PortalAuditActions.AcmeCertificateRefused).ShouldBe(2);
    }

    /// <summary>What a client is told when the portal's policy sends the names to a person; why is the audit trail's.</summary>
    private const string NotAutomatic =
        "A certificate for these names is not issued through ACME: a person has to review it. Ask for it on the registration authority's portal.";

    /// <summary>The order at <paramref name="location"/>, as it is stored.</summary>
    private static Task<AcmeOrder> StoredAsync(AcmeHost host, string? location)
    {
        var id = Guid.ParseExact(location!.Split('/')[^1], "N");
        return host.WithDbAsync(db => db.AcmeOrders.AsNoTracking().SingleAsync(o => o.Id == id));
    }

    [Fact]
    public async Task ARenameOnTheCa_StopsNeitherAnOpenOrder_NorANewOne()
    {
        await using var host = new AcmeHost(app);
        var (client, _) = await BoundClientAsync(host);
        using var __ = client;

        var open = await client.NewOrderAsync("before.example.org");
        open.Status.ShouldBe(HttpStatusCode.Created, open.Body);
        var before = await StoredAsync(host, open.Location);
        (before.TrustDomainId, before.ProfileId).ShouldBe((AcmeHost.TrustDomainId, AcmeHost.ServerProfileId));
        (before.TrustDomainName, before.ProfileName).ShouldBe((AcmeHost.TrustDomain, AcmeHost.ServerProfile));

        // Both get new names, and the CA keeps no memory of the old ones: only the ids still say which they are.
        await host.CaChangesAsync(catalog =>
        {
            catalog.TrustDomains.Single(t => t.Id == AcmeHost.TrustDomainId).Name = "Renamed Trust";
            catalog.Profiles.Single(p => p.Id == AcmeHost.ServerProfileId).Name = "Renamed Server";
        });

        await CompleteChallengesAsync(client, open, host);
        var finalized = await client.FinalizeAsync(open.Text("finalize"), TestAcmeClient.Csr(["before.example.org"]));
        finalized.Text("status").ShouldBe("valid", finalized.Body);
        var asked = host.Ca.Requests.ShouldHaveSingleItem();
        (asked.TrustDomainId, asked.ProfileId).ShouldBe((AcmeHost.TrustDomainId, AcmeHost.ServerProfileId));

        var next = await client.NewOrderAsync("after.example.org");
        next.Status.ShouldBe(HttpStatusCode.Created, next.Body);
        var after = await StoredAsync(host, next.Location);
        (after.TrustDomainId, after.ProfileId).ShouldBe((AcmeHost.TrustDomainId, AcmeHost.ServerProfileId));
        (after.TrustDomainName, after.ProfileName).ShouldBe(("Renamed Trust", "Renamed Server"));
        // The first order still says what the two were called when it was placed.
        (await StoredAsync(host, open.Location)).ProfileName.ShouldBe(AcmeHost.ServerProfile);
    }

    [Fact]
    public async Task AProfileMergedIntoAnother_IsOrderedAsTheOneItBecame()
    {
        await using var host = new AcmeHost(app, options => options.ProfileId = "prof_merged-away");
        var (client, _) = await BoundClientAsync(host);
        using var __ = client;
        await host.CaChangesAsync(catalog =>
            catalog.Profiles.Single(p => p.Id == AcmeHost.ServerProfileId).FormerIds.Add("prof_merged-away"));

        var order = await client.NewOrderAsync("merged.example.org");

        order.Status.ShouldBe(HttpStatusCode.Created, order.Body);
        (await StoredAsync(host, order.Location)).ProfileId.ShouldBe(AcmeHost.ServerProfileId);
    }

    [Fact]
    public async Task TheSettingsThatNamedThem_AreNotRead_AndNoOrderIsTaken()
    {
        await using var host = new AcmeHost(app, options => (options.TrustDomainId, options.ProfileId) = (null, null),
            ("Acme:TrustDomainName", AcmeHost.TrustDomain), ("Acme:ProfileName", AcmeHost.ServerProfile));
        // The portal does have the old settings; it is not that they went missing on the way.
        (await host.WithServicesAsync(services => Task.FromResult(services.GetRequiredService<IConfiguration>()["Acme:ProfileName"])))
            .ShouldBe(AcmeHost.ServerProfile);
        var (client, _) = await BoundClientAsync(host);
        using var __ = client;

        var refused = await client.NewOrderAsync("unset.example.org");

        refused.Status.ShouldBe(HttpStatusCode.InternalServerError);
        refused.Problem.ShouldBe("serverInternal");
        refused.Text("detail").ShouldBe(NoOrdersNow);
    }

    /// <summary>What a client is told when the server's own settings stand in the way; which setting is in the log.</summary>
    private const string NoOrdersNow = "This server cannot take orders at the moment. Try again later; if it goes on, tell the registration authority's staff.";

    [Theory]
    [InlineData(AcmeHost.TrustDomain, AcmeHost.ServerProfileId)]
    [InlineData(AcmeHost.TrustDomainId, AcmeHost.ServerProfile)]
    public async Task ANameWhereAnIdBelongs_FindsNothing(string trustDomain, string profile)
    {
        await using var host = new AcmeHost(app, options => (options.TrustDomainId, options.ProfileId) = (trustDomain, profile));
        var (client, _) = await BoundClientAsync(host);
        using var __ = client;

        var refused = await client.NewOrderAsync("named.example.org");

        refused.Status.ShouldBe(HttpStatusCode.InternalServerError);
        refused.Problem.ShouldBe("serverInternal");
        refused.Text("detail").ShouldBe(NoOrdersNow);
    }

    [Fact]
    public async Task AnOrganizationsTrustDomain_CountsForAcme_ByItsId()
    {
        // A profile that is neither issued automatically nor always reviewed: the audit entry of the refusal says
        // whether the account's organization is authorized for the trust domain. The client is not told.
        await using var host = new AcmeHost(app, options => options.ProfileId = AcmeHost.ClientProfileId);
        await host.CaChangesAsync(catalog => catalog.Profiles.Single(p => p.Id == AcmeHost.ClientProfileId).RequiresRaApproval = false);
        var email = NewEmail();
        await app.CreateUserAsync(email);
        var organizationId = await host.CreateOrganizationAsync($"Holder {Guid.NewGuid():N}", email, "holder.example.org");
        var (client, _) = await BoundClientAsync(host, organizationId: organizationId, email: email);
        using var __ = client;

        async Task<string> RefusalAsync()
        {
            var refused = await client.NewOrderAsync("holder.example.org");
            refused.Problem.ShouldBe("rejectedIdentifier", refused.Body);
            refused.Text("detail").ShouldBe(NotAutomatic);
            return (await app.AuditEventsAsync(email)).Last(e => e.Action == PortalAuditActions.AcmeCertificateRefused).Detail!;
        }

        // The trust domain's own name, on a row that never got an id.
        await host.WithDbAsync(db =>
        {
            db.OrganizationTrustDomains.Add(new OrganizationTrustDomain { OrganizationId = organizationId, TrustDomainName = AcmeHost.TrustDomain });
            return db.SaveChangesAsync();
        });
        (await RefusalAsync()).ShouldContain("not yet authorized for the trust domain");

        // Its id, under a name it no longer has.
        await host.WithDbAsync(db =>
        {
            db.OrganizationTrustDomains.Add(new OrganizationTrustDomain
            {
                OrganizationId = organizationId, TrustDomainId = AcmeHost.TrustDomainId, TrustDomainName = "What it was called",
            });
            return db.SaveChangesAsync();
        });
        (await RefusalAsync()).ShouldContain("requester is authorized for the trust domain");
    }

    [Fact]
    public async Task ADeactivatedAccount_CanDoNothingMore()
    {
        var (client, email) = await BoundClientAsync();
        using var __ = client;
        var accountUrl = client.AccountUrl!;

        var updated = await client.PostAsync(accountUrl, """{"contact":["mailto:new@example.test"]}""");
        updated.Json!["contact"]![0]!.GetValue<string>().ShouldBe("mailto:new@example.test");
        (await client.PostAsync(accountUrl, """{"contact":["tel:+15555550100"]}""")).Problem.ShouldBe("unsupportedContact");
        (await client.PostAsync(accountUrl, """{"status":"revoked"}""")).Problem.ShouldBe("malformed");

        var deactivated = await client.PostAsync(accountUrl, """{"status":"deactivated"}""");
        deactivated.Text("status").ShouldBe("deactivated");

        var after = await client.NewOrderAsync("gone.example.org");
        after.Status.ShouldBe(HttpStatusCode.Forbidden);
        after.Problem.ShouldBe("unauthorized");
        var again = await client.NewAccountAsync(onlyReturnExisting: true);
        again.Status.ShouldBe(HttpStatusCode.Forbidden);
        again.Problem.ShouldBe("unauthorized");
        (await app.AuditEventsAsync(email)).ShouldContain(e => e.Action == PortalAuditActions.AcmeAccountDeactivated);
    }

    [Fact]
    public async Task AnOrderPastItsExpiry_IsInvalid_AndItsAuthorizationsExpired()
    {
        var (client, _) = await BoundClientAsync();
        using var __ = client;
        var order = await client.NewOrderAsync("late.example.org");
        var orderId = Guid.ParseExact(order.Location!.Split('/')[^1], "N");
        await _host.WithDbAsync(db => db.AcmeOrders.Where(o => o.Id == orderId)
            .ExecuteUpdateAsync(set => set.SetProperty(o => o.ExpiresAt, DateTime.UtcNow.AddMinutes(-1))));

        (await client.PostAsync(order.Location, null)).Text("status").ShouldBe("invalid");
        var authorization = await client.PostAsync(order.Json!["authorizations"]![0]!.GetValue<string>(), null);
        authorization.Text("status").ShouldBe("expired");
        var answered = await client.PostAsync(authorization.Json!["challenges"]![0]!["url"]!.GetValue<string>(), "{}");
        answered.Text("status").ShouldBe("pending");
        _host.Web.Fetched.ShouldNotContain(u => u.Host == "late.example.org");
    }
}
