#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;

namespace Sigyll.Portal.Integration.Tests.Acme;

/// <summary>Things that must happen once even when two requests arrive together.</summary>
[Collection(PortalAppCollection.Name)]
public class AcmeConcurrencyTests(PortalApp app, AcmeHostFixture fixture) : IClassFixture<AcmeHostFixture>
{
    private readonly AcmeHost _host = fixture.Host;

    private async Task<string> NewUserAsync()
    {
        var email = $"acme-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        return email;
    }

    [Fact]
    public async Task TwoClientsBindingOneCredentialTogether_GetOneAccount()
    {
        var credential = await _host.CreateCredentialAsync(await NewUserAsync());
        var clients = new List<TestAcmeClient>();
        for (var i = 0; i < 4; i++)
            clients.Add(await _host.ClientAsync());

        var replies = await Task.WhenAll(clients.Select(c =>
            c.NewAccountAsync(c.ExternalAccountBinding(credential.KeyId, credential.MacKey))));

        replies.Count(r => r.Status == HttpStatusCode.Created).ShouldBe(1);
        replies.Where(r => r.Status != HttpStatusCode.Created).ShouldAllBe(r => r.Problem == "unauthorized");
        clients.ForEach(c => c.Dispose());
    }

    [Fact]
    public async Task OneNonceSentTwiceTogether_IsAcceptedOnce()
    {
        var credential = await _host.CreateCredentialAsync(await NewUserAsync());
        using var client = await _host.ClientAsync();
        (await client.NewAccountAsync(client.ExternalAccountBinding(credential.KeyId, credential.MacKey))).Status.ShouldBe(HttpStatusCode.Created);

        var nonce = await client.NewNonceAsync();
        var replies = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ =>
            client.PostAsync(client.AccountUrl!, null, new Bend { Nonce = nonce })));

        replies.Count(r => r.Status == HttpStatusCode.OK).ShouldBe(1);
        replies.Count(r => r.Problem == "badNonce").ShouldBe(5);
    }

    [Fact]
    public async Task AnOrderFinalizedTwiceTogether_IsIssuedOnce()
    {
        await using var host = new AcmeHost(app);
        var credential = await host.CreateCredentialAsync(await NewUserAsync());
        using var client = await host.ClientAsync();
        (await client.NewAccountAsync(client.ExternalAccountBinding(credential.KeyId, credential.MacKey))).Status.ShouldBe(HttpStatusCode.Created);

        var order = await client.NewOrderAsync("once.example.org");
        var authorization = await client.PostAsync(order.Json!["authorizations"]![0]!.GetValue<string>(), null);
        var challenge = authorization.Json!["challenges"]![0]!;
        var token = challenge["token"]!.GetValue<string>();
        host.Web.ServeChallenge("once.example.org", token, client.KeyAuthorization(token));

        // The challenge answered several times together is fetched once.
        var answers = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => client.PostAsync(challenge["url"]!.GetValue<string>(), "{}")));
        answers.ShouldAllBe(a => a.Status == HttpStatusCode.OK);
        host.Web.Fetched.Count(u => u.Host == "once.example.org").ShouldBe(1);
        (await client.PostAsync(order.Location!, null)).Text("status").ShouldBe("ready");

        var finalized = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ =>
            client.FinalizeAsync(order.Text("finalize"), TestAcmeClient.Csr(["once.example.org"]))));
        finalized.Count(f => f.Status == HttpStatusCode.OK).ShouldBe(1);
        finalized.Count(f => f.Problem == "orderNotReady").ShouldBe(3);
        host.Ca.Requests.Count.ShouldBe(1);
    }
}
