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
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Downloads;
using Sigyll.Common.Services.Tefca;
using Xunit;

namespace Sigyll.Signing.Tests;

/// <summary>
/// CRLs and CA certificates are downloaded only from the safe download URLs an Admin lists: what an entry covers,
/// what the downloader does with a listed and an unlisted address, how the list is kept, and what a check of a CA's
/// published addresses reports.
/// </summary>
public class SafeDownloadTests
{
    private const string Safe = "https://pki.example.test/";

    private readonly TestDbContextFactory _dbFactory = new();
    private readonly ScriptedHandler _http = new();

    private SafeDownloader Downloader(SafeDownloadLimits? limits = null) =>
        new(_dbFactory, new OneClientFactory(_http), NullLogger<SafeDownloader>.Instance, limits);

    private SafeDownloadService List(IOperatorContext? op = null) => new(_dbFactory, op ?? TestOperators.Full);

    // --- What an entry covers ---

    [Theory]
    [InlineData("https://pki.example.test", "https://pki.example.test/")]
    [InlineData("HTTPS://PKI.Example.Test/", "https://pki.example.test/")]
    [InlineData(" https://pki.example.test/crls ", "https://pki.example.test/crls/")]
    [InlineData("https://pki.example.test:8443/a/b/", "https://pki.example.test:8443/a/b/")]
    [InlineData("http://pki.example.test:80/", "http://pki.example.test/")]
    public void AnEntry_IsStoredAsSchemeHostAndFolder(string typed, string stored) =>
        SafeDownloadList.Normalize(typed).ShouldBe((stored, null));

    [Theory]
    [InlineData("", "Type the URL")]
    [InlineData("pki.example.test", "is not a full URL")]
    [InlineData("ftp://pki.example.test/", "is not a full URL")]
    [InlineData("https://someone@pki.example.test/", "Leave out the user name")]
    [InlineData("https://pki.example.test/?x=1", "Leave out everything from the ?")]
    [InlineData("https://pki.example.test/a%2Fb/", "encoded slash or dot")]
    public void AnEntryThatIsNotAHostAndFolder_IsRefused(string typed, string why)
    {
        var (url, error) = SafeDownloadList.Normalize(typed);
        url.ShouldBeNull();
        error!.ShouldContain(why);
    }

    [Theory]
    // The same scheme and host: fetched as written, query and all.
    [InlineData("https://pki.example.test/", "https://pki.example.test/crls/Lab%20CA.crl", "https://pki.example.test/crls/Lab%20CA.crl")]
    [InlineData("https://pki.example.test/", "https://PKI.example.test/a.crl?x=1", "https://pki.example.test/a.crl?x=1")]
    // An https entry takes the http address certificates carry, over https.
    [InlineData("https://pki.example.test/", "http://pki.example.test/crls/a.crl", "https://pki.example.test/crls/a.crl")]
    [InlineData("https://pki.example.test:8443/", "http://pki.example.test/a.crl", "https://pki.example.test:8443/a.crl")]
    // An http entry allows http.
    [InlineData("http://pki.example.test/", "http://pki.example.test/a.crl", "http://pki.example.test/a.crl")]
    // Only the folder listed.
    [InlineData("https://pki.example.test/crls/", "https://pki.example.test/crls/a.crl", "https://pki.example.test/crls/a.crl")]
    public void AnAddressUnderAnEntry_IsFetched(string entry, string address, string fetched) =>
        SafeDownloadList.Resolve([entry], address)!.AbsoluteUri.ShouldBe(fetched);

    [Theory]
    // An http entry allows http only.
    [InlineData("http://pki.example.test/", "https://pki.example.test/a.crl")]
    // Another port is another site.
    [InlineData("https://pki.example.test/", "https://pki.example.test:8443/a.crl")]
    [InlineData("https://pki.example.test/", "http://pki.example.test:8080/a.crl")]
    [InlineData("http://pki.example.test/", "http://pki.example.test:8080/a.crl")]
    // Hosts that only look like the listed one.
    [InlineData("https://pki.example.test/", "https://pki.example.test.elsewhere.test/a.crl")]
    [InlineData("https://pki.example.test/", "https://notpki.example.test/a.crl")]
    [InlineData("https://pki.example.test/", "https://example.test/a.crl")]
    [InlineData("https://pki.example.test/", "https://pki.example.test@elsewhere.test/a.crl")]
    [InlineData("https://pki.example.test/", "https://elsewhere.test/pki.example.test/a.crl")]
    [InlineData("https://pki.example.test/", "https://elsewhere.test/?https://pki.example.test/a.crl")]
    // A name and password are never sent anywhere.
    [InlineData("https://pki.example.test/", "https://someone:secret@pki.example.test/a.crl")]
    // Outside the folder listed, however it is spelled.
    [InlineData("https://pki.example.test/crls/", "https://pki.example.test/certs/a.cer")]
    [InlineData("https://pki.example.test/crls/", "https://pki.example.test/crls")]
    [InlineData("https://pki.example.test/crls/", "https://pki.example.test/crlsx/a.crl")]
    [InlineData("https://pki.example.test/crls/", "https://pki.example.test/crls/../private/a.crl")]
    [InlineData("https://pki.example.test/crls/", "https://pki.example.test/crls/%2e%2e/private/a.crl")]
    [InlineData("https://pki.example.test/crls/", "https://pki.example.test/crls/..%2Fprivate/a.crl")]
    [InlineData("https://pki.example.test/crls/", "https://pki.example.test/CRLS/a.crl")]
    // Not a web address at all.
    [InlineData("https://pki.example.test/", "ldap://pki.example.test/a.crl")]
    [InlineData("https://pki.example.test/", "file:///etc/passwd")]
    [InlineData("https://pki.example.test/", "/crls/a.crl")]
    [InlineData("https://pki.example.test/", "")]
    public void AnAddressUnderNoEntry_IsNotFetched(string entry, string address) =>
        SafeDownloadList.Resolve([entry], address).ShouldBeNull();

    // --- The downloader ---

    [Fact]
    public async Task WithNothingListed_NothingIsAsked()
    {
        var download = await Downloader().GetAsync("http://pki.example.test/crls/a.crl");

        download.Status.ShouldBe(SafeDownloadStatus.NotListed);
        download.Bytes.ShouldBeNull();
        download.Problem.ShouldBe("http://pki.example.test/crls/a.crl was not downloaded: it is not under a safe download URL. " +
            "An Admin lists it under Safe download URLs in the menu.");
        _http.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task AnHttpAddressUnderAnHttpsEntry_IsReadOverHttps()
    {
        await ListAsync(Safe);
        _http.Answer("https://pki.example.test/crls/a.crl", [1, 2, 3]);

        var download = await Downloader().GetAsync("http://pki.example.test/crls/a.crl");

        download.Status.ShouldBe(SafeDownloadStatus.Downloaded);
        download.Bytes.ShouldBe([1, 2, 3]);
        download.FetchedFrom!.AbsoluteUri.ShouldBe("https://pki.example.test/crls/a.crl");
        _http.Requests.ShouldBe(["https://pki.example.test/crls/a.crl"]);
    }

    [Fact]
    public async Task AFreshDownload_AsksPastCaches()
    {
        await ListAsync(Safe);
        _http.AnswerAnything([9]);

        (await Downloader().GetAsync("https://pki.example.test/crls/a.crl", fresh: true)).Succeeded.ShouldBeTrue();

        _http.Requests.Single().ShouldStartWith("https://pki.example.test/crls/a.crl?_t=");
    }

    [Fact]
    public async Task ARedirect_IsFollowedOnlyToAnAddressThatIsListed()
    {
        await ListAsync(Safe);
        _http.Redirect("https://pki.example.test/old.crl", "/crls/new.crl");
        _http.Answer("https://pki.example.test/crls/new.crl", [7]);
        _http.Redirect("https://pki.example.test/away.crl", "https://elsewhere.test/a.crl");
        _http.Answer("https://elsewhere.test/a.crl", [8]);

        var moved = await Downloader().GetAsync("https://pki.example.test/old.crl");
        moved.Bytes.ShouldBe([7]);
        moved.FetchedFrom!.AbsoluteUri.ShouldBe("https://pki.example.test/crls/new.crl");

        var away = await Downloader().GetAsync("https://pki.example.test/away.crl");
        away.Status.ShouldBe(SafeDownloadStatus.NotListed);
        away.Bytes.ShouldBeNull();
        away.Problem!.ShouldContain("redirects to https://elsewhere.test/a.crl, which is not under a safe download URL");
        _http.Requests.ShouldNotContain("https://elsewhere.test/a.crl");
    }

    [Fact]
    public async Task RedirectsWithoutEnd_AreGivenUp()
    {
        await ListAsync(Safe);
        _http.Redirect("https://pki.example.test/a.crl", "https://pki.example.test/a.crl");

        var download = await Downloader(new SafeDownloadLimits { MaxRedirects = 2 }).GetAsync("https://pki.example.test/a.crl");

        download.Status.ShouldBe(SafeDownloadStatus.NoAnswer);
        download.Problem!.ShouldContain("redirects more than 2 times");
        _http.Requests.Count.ShouldBe(3);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AFileOverTheLimit_IsNotRead_WhetherOrNotTheServerSaysItsLength(bool saysLength)
    {
        await ListAsync(Safe);
        _http.Answer("https://pki.example.test/big.crl", new byte[5000], saysLength);

        var download = await Downloader(new SafeDownloadLimits { MaxBytes = 4096 }).GetAsync("https://pki.example.test/big.crl");

        download.Status.ShouldBe(SafeDownloadStatus.NoAnswer);
        download.Bytes.ShouldBeNull();
        download.Problem!.ShouldContain("is larger than");
    }

    [Fact]
    public async Task ASiteThatDoesNotAnswerInTime_IsGivenUp()
    {
        await ListAsync(Safe);
        _http.Hang("https://pki.example.test/slow.crl");

        var download = await Downloader(new SafeDownloadLimits { Timeout = TimeSpan.FromMilliseconds(100) })
            .GetAsync("https://pki.example.test/slow.crl");

        download.Status.ShouldBe(SafeDownloadStatus.NoAnswer);
        download.Problem.ShouldBe("https://pki.example.test/slow.crl did not answer within 0 seconds.");
    }

    [Fact]
    public async Task AnErrorStatusAndAnUnreachableSite_AreNoAnswer()
    {
        await ListAsync(Safe);
        _http.Fail("https://pki.example.test/down.crl", new HttpRequestException("No such host is known."));

        var missing = await Downloader().GetAsync("https://pki.example.test/missing.crl");
        missing.Status.ShouldBe(SafeDownloadStatus.NoAnswer);
        missing.Problem.ShouldBe("https://pki.example.test/missing.crl answered HTTP 404 Not Found.");

        var down = await Downloader().GetAsync("https://pki.example.test/down.crl");
        down.Status.ShouldBe(SafeDownloadStatus.NoAnswer);
        down.Problem.ShouldBe("https://pki.example.test/down.crl could not be reached: No such host is known.");
    }

    [Fact]
    public async Task TheTefcaProbe_ReportsAnUnlistedAddress_WithoutAskingIt()
    {
        var probe = new HttpUrlReachabilityProbe(Downloader());

        (await probe.ProbeAsync(new Uri("http://pki.example.test/crls/a.crl")))!.ShouldContain("not under a safe download URL");
        _http.Requests.ShouldBeEmpty();

        await ListAsync(Safe);
        _http.AnswerAnything([1]);
        (await probe.ProbeAsync(new Uri("http://pki.example.test/crls/a.crl"))).ShouldBeNull();
    }

    // --- Keeping the list ---

    [Fact]
    public async Task ListingAndRemoving_AreForAdmins_AndAreRecorded()
    {
        var operate = TestOperators.With(Permission.View, Permission.Operate);
        await Should.ThrowAsync<OperatorAccessDeniedException>(() => List(operate).AddAsync(Safe));

        var added = await List().AddAsync("https://PKI.example.test");
        added.Error.ShouldBeNull();
        added.Listed!.Url.ShouldBe(Safe);

        (await List().AddAsync(Safe)).Error.ShouldBe("https://pki.example.test/ is already listed.");
        (await List().AddAsync("pki.example.test")).Error!.ShouldContain("is not a full URL");
        (await List(operate).GetAllAsync()).Select(u => u.Url).ShouldBe([Safe]);

        await Should.ThrowAsync<OperatorAccessDeniedException>(() => List(operate).RemoveAsync(added.Listed.Id));
        await List().RemoveAsync(added.Listed.Id);
        (await List().GetAllAsync()).ShouldBeEmpty();

        await using var db = _dbFactory.CreateDbContext();
        var recorded = await db.AuditEvents.OrderBy(e => e.Id).Select(e => new { e.Action, e.EntityName }).ToListAsync();
        recorded.Select(e => e.Action).ShouldBe([AuditActions.SafeDownloadUrlAdded, AuditActions.SafeDownloadUrlRemoved]);
        recorded.ShouldAllBe(e => e.EntityName == Safe);
    }

    [Fact]
    public async Task BaseUrlsNotYetCovered_AreOffered_AndNothingIsListedUntilAnAdminDoes()
    {
        await using (var db = _dbFactory.CreateDbContext())
        {
            var lab = new TrustDomain { Name = "Lab", Enabled = true };
            var other = new TrustDomain { Name = "Other", Enabled = true };
            db.TrustDomains.AddRange(lab, other);
            await db.SaveChangesAsync();
            db.TrustDomainBaseUrls.AddRange(
                new TrustDomainBaseUrl { TrustDomainId = lab.Id, Url = "http://pki.example.test" },
                new TrustDomainBaseUrl { TrustDomainId = other.Id, Url = "http://pki.example.test/" },
                new TrustDomainBaseUrl { TrustDomainId = other.Id, Url = "http://localhost:5033/files", SortOrder = 1 });
            await db.SaveChangesAsync();
        }

        var offered = await List().SuggestionsAsync();
        offered.Select(s => s.Url).ShouldBe(["https://pki.example.test/", "http://localhost:5033/files/"], ignoreOrder: true);
        offered.Single(s => s.Url == Safe).TrustDomains.ShouldBe(["Lab", "Other"]);
        (await List().GetAllAsync()).ShouldBeEmpty();
        (await Downloader().GetAsync("http://pki.example.test/crls/a.crl")).Status.ShouldBe(SafeDownloadStatus.NotListed);

        await List().AddAsync(Safe);
        (await List().SuggestionsAsync()).Select(s => s.Url).ShouldBe(["http://localhost:5033/files/"]);
    }

    // --- Checking a CA's published addresses ---

    [Fact]
    public async Task ACheckOfACasAddresses_SaysWhatIsAtEach()
    {
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ca = SelfSigned("CN=Lab CA", caKey);
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = SelfSigned("CN=Another CA", otherKey);

        int caId;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var trustDomain = new TrustDomain { Name = "Lab", Enabled = true };
            db.TrustDomains.Add(trustDomain);
            await db.SaveChangesAsync();
            var entity = new CaCertificate
            {
                TrustDomainId = trustDomain.Id, Name = "Lab CA", Subject = ca.Subject, X509CertificatePem = ca.ExportCertificatePem(),
                Thumbprint = ca.Thumbprint, SerialNumber = ca.SerialNumber, NotBefore = ca.NotBefore, NotAfter = ca.NotAfter,
                KeyAlgorithm = "ECDSA", AddressesSetAt = DateTime.UtcNow,
            };
            db.CaCertificates.Add(entity);
            await db.SaveChangesAsync();
            caId = entity.Id;
            var order = 0;
            db.CaPublishedAddresses.AddRange(new (CaAddressKind Kind, string Url)[]
            {
                (CaAddressKind.Crl, "http://pki.example.test/crls/Lab%20CA.crl"),
                (CaAddressKind.Crl, "http://pki.example.test/crl/other.crl"),
                (CaAddressKind.Crl, "http://pki.example.test/crl/page.crl"),
                (CaAddressKind.Crl, "http://elsewhere.test/crls/Lab%20CA.crl"),
                (CaAddressKind.Certificate, "http://pki.example.test/certs/Lab%20CA.cer"),
                (CaAddressKind.Certificate, "http://pki.example.test/certs/pem.cer"),
                (CaAddressKind.Certificate, "http://pki.example.test/certs/other.cer"),
                (CaAddressKind.Certificate, "http://pki.example.test/certs/gone.cer"),
            }.Select(a => new CaPublishedAddress { CaCertificateId = caId, Kind = a.Kind, Url = a.Url, IsWritten = order == 0, SortOrder = order++ }));
            await db.SaveChangesAsync();
        }

        await ListAsync(Safe);
        _http.Answer("https://pki.example.test/crls/Lab%20CA.crl", Crl(ca, 4));
        _http.Answer("https://pki.example.test/crl/other.crl", Crl(other, 1));
        _http.Answer("https://pki.example.test/crl/page.crl", "<html>not found</html>"u8.ToArray());
        _http.Answer("https://pki.example.test/certs/Lab%20CA.cer", ca.RawData);
        _http.Answer("https://pki.example.test/certs/pem.cer", System.Text.Encoding.ASCII.GetBytes(ca.ExportCertificatePem()));
        _http.Answer("https://pki.example.test/certs/other.cer", other.RawData);

        var service = new CaAddressService(_dbFactory, TestOperators.With(Permission.View), new AuditTrail(_dbFactory, TestOperators.Full),
            NullLogger<CaAddressService>.Instance, downloader: Downloader());
        const string site = "http://pki.example.test/";
        var found = (await service.CheckPublishedAsync(caId)).ToDictionary(c => c.Url);

        found[site + "crls/Lab%20CA.crl"].Outcome.ShouldBe(CaAddressOutcome.Right);
        found[site + "crls/Lab%20CA.crl"].Detail.ShouldStartWith("A CRL this CA signed is there. Next update ");
        found[site + "crls/Lab%20CA.crl"].Detail.ShouldEndWith(" Read over https.");
        found[site + "crl/other.crl"].Outcome.ShouldBe(CaAddressOutcome.SomethingElse);
        found[site + "crl/other.crl"].Detail.ShouldStartWith("A CRL of another issuer is there: CN=Another CA.");
        found[site + "crl/page.crl"].Outcome.ShouldBe(CaAddressOutcome.SomethingElse);
        found[site + "crl/page.crl"].Detail.ShouldStartWith("The file there (22 bytes) is not a CRL.");
        found[site + "certs/Lab%20CA.cer"].Outcome.ShouldBe(CaAddressOutcome.Right);
        found[site + "certs/pem.cer"].Outcome.ShouldBe(CaAddressOutcome.Right);
        found[site + "certs/other.cer"].Outcome.ShouldBe(CaAddressOutcome.SomethingElse);
        found[site + "certs/other.cer"].Detail.ShouldStartWith("Another certificate is there: CN=Another CA, serial ");
        found[site + "certs/gone.cer"].Outcome.ShouldBe(CaAddressOutcome.NoAnswer);
        found[site + "certs/gone.cer"].Detail.ShouldBe("https://pki.example.test/certs/gone.cer answered HTTP 404 Not Found.");

        found["http://elsewhere.test/crls/Lab%20CA.crl"].Outcome.ShouldBe(CaAddressOutcome.NotListed);
        _http.Requests.ShouldNotContain(r => r.Contains("elsewhere.test"));
    }

    private async Task ListAsync(string url)
    {
        await using var db = _dbFactory.CreateDbContext();
        db.SafeDownloadUrls.Add(new SafeDownloadUrl { Url = url, CreatedBy = "test", CreatedAt = DateTime.UtcNow });
        await db.SaveChangesAsync();
    }

    private static X509Certificate2 SelfSigned(string subject, ECDsa key)
    {
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
    }

    private static byte[] Crl(X509Certificate2 issuer, int number) =>
        new CertificateRevocationListBuilder().Build(issuer, number, DateTimeOffset.UtcNow.AddDays(7), HashAlgorithmName.SHA256);

    private sealed class OneClientFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name)
        {
            name.ShouldBe(SafeDownloader.ClientName);
            return new HttpClient(handler, disposeHandler: false);
        }
    }

    /// <summary>Answers the addresses it was told about and 404 for the rest; like the real client, it follows no redirect.</summary>
    private sealed class ScriptedHandler : HttpMessageHandler
    {
        private readonly Dictionary<string, Func<CancellationToken, Task<HttpResponseMessage>>> _answers = new();
        private Func<CancellationToken, Task<HttpResponseMessage>>? _anything;
        private readonly List<string> _requests = [];

        public IReadOnlyList<string> Requests => _requests;

        public void Answer(string url, byte[] body, bool saysLength = true) => _answers[url] = _ => Task.FromResult(Body(body, saysLength));

        public void AnswerAnything(byte[] body) => _anything = _ => Task.FromResult(Body(body, true));

        public void Redirect(string url, string location) => _answers[url] = _ =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.Found);
            response.Headers.Location = new Uri(location, UriKind.RelativeOrAbsolute);
            return Task.FromResult(response);
        };

        public void Hang(string url) => _answers[url] = async ct =>
        {
            await Task.Delay(Timeout.Infinite, ct);
            return new HttpResponseMessage(HttpStatusCode.OK);
        };

        public void Fail(string url, Exception failure) => _answers[url] = _ => Task.FromException<HttpResponseMessage>(failure);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var url = request.RequestUri!.AbsoluteUri;
            _requests.Add(url);
            // A fresh download adds a query of its own; the file it asks for is the same.
            var asked = System.Text.RegularExpressions.Regex.Replace(url, @"[?&]_t=\d+$", "");
            return _answers.TryGetValue(asked, out var answer) ? answer(ct)
                : _anything != null ? _anything(ct)
                : Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }

        private static HttpResponseMessage Body(byte[] body, bool saysLength) => new(HttpStatusCode.OK)
        {
            // A stream of unknown length is how a server that does not say the length looks to the client.
            Content = saysLength ? new ByteArrayContent(body) : new StreamContent(new NoLengthStream(body)),
        };
    }

    private sealed class NoLengthStream(byte[] bytes) : MemoryStream(bytes)
    {
        public override bool CanSeek => false;
    }
}
