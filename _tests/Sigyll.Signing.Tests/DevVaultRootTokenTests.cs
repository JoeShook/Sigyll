#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Shouldly;
using Sigyll.Vault.Hosting;

namespace Sigyll.Signing.Tests;

/// <summary>
/// The Vault the AppHost runs on a developer's machine: its root token is the random one Vault made, kept in the init
/// state file, never the fixed one of earlier versions, and never in a log.
/// </summary>
public sealed class DevVaultRootTokenTests : IDisposable
{
    private const string Alias = "root-token";
    private const string RealToken = "hvs.the-real-root-token";
    private const string UnsealKey = "the-unseal-key";

    private readonly string _initFile = Path.Combine(Path.GetTempPath(), $"vault-test-{Guid.NewGuid():N}-init.json");
    private readonly Lines _log = new();

    public void Dispose() => File.Delete(_initFile);

    [Fact]
    public async Task ANewVault_IsUsedWithTheTokenItMade_AndNoFixedOneIsAdded()
    {
        var vault = new FakeVault { Initialized = false, Sealed = true };

        (await EnsureAsync(vault)).ShouldBe(RealToken);

        vault.Tokens.ShouldBe([RealToken]);
        VaultInitStateStore.TryLoad(_initFile)!.RootToken.ShouldBe(RealToken);
    }

    [Fact]
    public async Task AVaultFromBefore_IsReusedAsItIs_AndItsFixedTokenIsRevoked()
    {
        SaveInitState();
        var before = await File.ReadAllTextAsync(_initFile);
        var vault = new FakeVault { Tokens = { RealToken, Alias } };

        (await EnsureAsync(vault)).ShouldBe(RealToken);

        vault.Tokens.ShouldBe([RealToken]);
        vault.InitCalls.ShouldBe(0);
        (await File.ReadAllTextAsync(_initFile)).ShouldBe(before);
    }

    [Fact]
    public async Task WhenVaultRefusesToRevokeIt_TheLogSaysSo_WithoutTheToken()
    {
        SaveInitState();
        var vault = new FakeVault { Tokens = { RealToken, Alias }, RefuseTokenChanges = true };

        (await EnsureAsync(vault)).ShouldBe(RealToken);

        _log.ShouldContain(line => line.StartsWith("Warning") && line.Contains("Could not revoke"));
    }

    [Fact]
    public async Task WhenTheTokenInTheFileNoLongerWorks_TheFixedOneIsKept_SoTheVaultStaysUsable()
    {
        SaveInitState();
        var vault = new FakeVault { Tokens = { Alias } };

        (await EnsureAsync(vault)).ShouldBe(Alias);

        vault.Tokens.ShouldBe([Alias]);
        _log.ShouldContain(line => line.StartsWith("Warning") && line.Contains(_initFile));
    }

    [Fact]
    public async Task WhenNoTokenWorks_TheErrorNamesTheFile_AndNotTheToken()
    {
        SaveInitState();

        var error = await Should.ThrowAsync<InvalidOperationException>(() => EnsureAsync(new FakeVault()));

        error.Message.ShouldContain(_initFile);
        error.ToString().ShouldNotContain(RealToken);
    }

    [Fact]
    public void TheInitState_DoesNotPrintWhatItHolds()
    {
        var text = new VaultInitState(RealToken, [UnsealKey]).ToString();

        text.ShouldNotContain(RealToken);
    }

    private void SaveInitState() => VaultInitStateStore.Save(_initFile, new VaultInitState(RealToken, [UnsealKey]));

    private async Task<string> EnsureAsync(FakeVault vault)
    {
        using var client = new HttpClient(vault) { BaseAddress = new Uri("https://vault.test") };
        try
        {
            return await VaultServerConfigurator.EnsureVaultUsableAsync(client, _initFile, Alias, _log, CancellationToken.None);
        }
        finally
        {
            foreach (var line in _log)
            {
                line.ShouldNotContain(RealToken);
                line.ShouldNotContain($"'{Alias}'");
                line.ShouldNotContain(UnsealKey);
            }
        }
    }

    private sealed class Lines : List<string>, ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Add($"{logLevel}: {formatter(state, exception)} {exception}");
    }

    /// <summary>As much of Vault as the AppHost talks to here. Its refusals repeat the request, to show up in a log that quotes them.</summary>
    private sealed class FakeVault : HttpMessageHandler
    {
        public bool Initialized { get; set; } = true;
        public bool Sealed { get; set; }
        public bool RefuseTokenChanges { get; init; }
        public List<string> Tokens { get; } = [];
        public int InitCalls { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct);
            var token = request.Headers.TryGetValues("X-Vault-Token", out var sent) ? sent.Single() : null;
            string Field(string name) => JsonDocument.Parse(body).RootElement.GetProperty(name).GetString()!;
            HttpResponseMessage Refuse(HttpStatusCode code) => Answer(new { errors = new[] { $"refused: {body} {token}" } }, code);

            switch (request.RequestUri!.AbsolutePath)
            {
                case "/v1/sys/health": return Answer(new { });
                case "/v1/sys/init" when request.Method == HttpMethod.Get: return Answer(new { initialized = Initialized });
                case "/v1/sys/init":
                    InitCalls++;
                    Initialized = true;
                    Tokens.Add(RealToken);
                    return Answer(new { keys = new[] { UnsealKey }, keys_base64 = new[] { UnsealKey }, root_token = RealToken });
                case "/v1/sys/seal-status": return Answer(new { @sealed = Sealed, t = 1, n = 1, progress = 0 });
                case "/v1/sys/unseal":
                    Sealed = Field("key") != UnsealKey;
                    return Answer(new { @sealed = Sealed, t = 1, n = 1, progress = 0 });
            }

            if (token is null || !Tokens.Contains(token)) return Refuse(HttpStatusCode.Forbidden);
            switch (request.RequestUri.AbsolutePath)
            {
                case "/v1/auth/token/lookup-self": return Answer(new { data = new { id = token } });
                case "/v1/auth/token/lookup": return Tokens.Contains(Field("token")) ? Answer(new { }) : Refuse(HttpStatusCode.Forbidden);
                case "/v1/auth/token/create" or "/v1/auth/token/revoke" when RefuseTokenChanges: return Refuse(HttpStatusCode.BadRequest);
                case "/v1/auth/token/create": Tokens.Add(Field("id")); return Answer(new { });
                case "/v1/auth/token/revoke": Tokens.Remove(Field("token")); return new HttpResponseMessage(HttpStatusCode.NoContent);
                case "/v1/sys/mounts": return Answer(new Dictionary<string, object> { ["secret/"] = new { type = "kv" } });
                default: return Refuse(HttpStatusCode.NotFound);
            }
        }

        private static HttpResponseMessage Answer(object body, HttpStatusCode code = HttpStatusCode.OK) =>
            new(code) { Content = new StringContent(JsonSerializer.Serialize(body)) };
    }
}
