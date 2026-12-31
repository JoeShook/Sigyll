#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services.Signing;
using Sigyll.Did.Services;
using Sigyll.Did.ViewModels;
using Sigyll.Vc.Services;
using Sigyll.Vc.ViewModels;

namespace Sigyll.Signing.Tests;

public class CredentialVerifierTests
{
    private const string MemberSchema = """
        {
          "type": "object",
          "required": ["name", "role"],
          "properties": {
            "name": { "type": "string" },
            "role": { "type": "string" }
          },
          "additionalProperties": false
        }
        """;

    private readonly TestDbContextFactory _dbFactory = new();
    private readonly LocalSigningProvider _signing = new();

    [Fact]
    public async Task Verify_ValidCredential_ReturnsValid()
    {
        var jwt = await IssueOneAsync();
        var verifier = new CredentialVerifier(_dbFactory, TestOperators.Full);

        var result = await verifier.VerifyAsync(jwt);

        result.Valid.ShouldBeTrue(result.Message);
    }

    [Fact]
    public async Task Verify_TamperedSignature_ReturnsInvalid()
    {
        var jwt = await IssueOneAsync();
        var verifier = new CredentialVerifier(_dbFactory, TestOperators.Full);

        // Tamper a character near the start of the signature segment.
        // (The very last char in base64url only encodes a couple of bits and flipping it
        //  can yield bytes equivalent to the original.)
        var lastDot = jwt.LastIndexOf('.');
        var sig = jwt[(lastDot + 1)..];
        var ch = sig[0];
        var flippedFirst = ch == 'A' ? 'B' : 'A';
        var tampered = jwt[..(lastDot + 1)] + flippedFirst + sig[1..];

        var result = await verifier.VerifyAsync(tampered);

        result.Valid.ShouldBeFalse();
        result.Message.ShouldContain("Signature");
    }

    [Fact]
    public async Task Verify_UnknownIssuer_ReturnsInvalid()
    {
        var jwt = await IssueOneAsync();

        // Wipe DID Documents from the DB; verifier will fail to resolve issuer.
        await using (var db = _dbFactory.CreateDbContext())
        {
            db.DidDocuments.RemoveRange(db.DidDocuments);
            await db.SaveChangesAsync();
        }

        var verifier = new CredentialVerifier(_dbFactory, TestOperators.Full);
        var result = await verifier.VerifyAsync(jwt);

        result.Valid.ShouldBeFalse();
        result.Message.ShouldContain("Unknown issuer");
    }

    [Fact]
    public async Task Verify_MalformedJwt_ReturnsInvalid()
    {
        var verifier = new CredentialVerifier(_dbFactory, TestOperators.Full);
        var result = await verifier.VerifyAsync("not.a.valid-jwt-because.too.many.segments");

        result.Valid.ShouldBeFalse();
    }

    [Fact]
    public async Task Verify_RevokedCredential_SaysSo()
    {
        var jwt = await IssueOneAsync();
        await using var db = _dbFactory.CreateDbContext();
        var issued = await db.IssuedCredentials.SingleAsync();
        await new CredentialIssuanceService(_dbFactory, TestOperators.Full, _signing, NullLogger<CredentialIssuanceService>.Instance)
            .RevokeAsync(issued.Id);

        var result = await new CredentialVerifier(_dbFactory, TestOperators.Full).VerifyAsync(jwt);

        result.Valid.ShouldBeFalse();
        result.Message.ShouldStartWith("Credential was revoked at ");
    }

    [Theory]
    [InlineData("iss", "\"did:key:zSomeoneElse\"", "names the issuer 'did:key:zSomeoneElse'")]
    [InlineData("iss", null, "names the issuer ''")]
    [InlineData("nbf", "32503680000", "not valid before 3000-01-01")]
    [InlineData("nbf", "\"soon\"", "could not be read")]
    [InlineData("exp", "946684800", "expired at 2000-01-01")]
    [InlineData("exp", "1e300", "could not be read")]
    [InlineData("exp", null, null)]
    [InlineData("nbf", "946684800.5", null)]
    public async Task Verify_AWellSignedCredential_IsHeldToItsIssuerAndDates(string claim, string? value, string? problem)
    {
        var issued = await IssueOneAsync();
        await using var db = _dbFactory.CreateDbContext();
        var key = await db.DidDocuments.SelectMany(d => d.VerificationMethods).SingleAsync();
        var (header, payload, _) = CredentialJwtBuilder.Decompose(issued);
        var changed = JsonNode.Parse(payload)!.AsObject();
        changed.Remove(claim);
        if (value is not null)
            changed[claim] = JsonNode.Parse(value);
        var jwt = await CredentialJwtBuilder.BuildAsync(key, JsonNode.Parse(header)!.AsObject(), changed, _signing);

        var result = await new CredentialVerifier(_dbFactory, TestOperators.Full).VerifyAsync(jwt);

        result.Valid.ShouldBe(problem is null, result.Message);
        result.Message.ShouldContain(problem ?? "Verified.");
    }

    private async Task<string> IssueOneAsync()
    {
        var didService = new DidIssuanceService(
            _dbFactory, TestOperators.Full, [new DidKeyMethodProvider()], _signing, NullLogger<DidIssuanceService>.Instance);

        await using var db = _dbFactory.CreateDbContext();
        var td = new TrustDomain { Name = "td" };
        var tmpl = new DidTemplate { Name = "key-ed25519", Method = "key", KeyAlgorithm = "Ed25519", DefaultPurposes = "assertionMethod" };
        var schema = new CredentialSchema
        {
            Name = "MemberCredential",
            Format = "jwt_vc",
            ClaimsSchemaJson = MemberSchema,
            DefaultValidityDays = 365
        };
        db.TrustDomains.Add(td);
        db.DidTemplates.Add(tmpl);
        db.CredentialSchemas.Add(schema);
        await db.SaveChangesAsync();

        var mint = await didService.IssueDidAsync(new DidIssuanceRequest(td.Id, tmpl.Id));

        var credentialService = new CredentialIssuanceService(_dbFactory, TestOperators.Full, _signing, NullLogger<CredentialIssuanceService>.Instance);
        var result = await credentialService.IssueAsync(new CredentialIssuanceRequest(
            td.Id, schema.Id, mint.DidDocumentId,
            "did:key:zSubject",
            """{ "name": "Joe", "role": "engineer" }"""));

        return result.SignedCredential;
    }
}
