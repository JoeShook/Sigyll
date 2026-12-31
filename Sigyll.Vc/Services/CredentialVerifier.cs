#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using SimpleBase;
using Sigyll.Common.Data;
using Sigyll.Common.Security;
using Sigyll.Vc.ViewModels;

namespace Sigyll.Vc.Services;

/// <summary>
/// Verifies a JWT-VC by resolving the issuer DID from the kid header, fetching the
/// verification method's public key, and checking the EdDSA signature, that the credential names that issuer, its
/// dates, and whether this Sigyll issued it and revoked it since. The credential itself carries no status address,
/// so only this Sigyll can tell that it was revoked.
/// Phase A: only Ed25519 (did:key); future phases extend to other key algorithms / methods.
/// </summary>
public class CredentialVerifier
{
    private readonly IDbContextFactory<SigyllDbContext> _dbFactory;
    private readonly IOperatorContext _operator;

    public CredentialVerifier(IDbContextFactory<SigyllDbContext> dbFactory, IOperatorContext operatorContext)
    {
        _dbFactory = dbFactory;
        _operator = operatorContext;
    }

    public async Task<CredentialVerifyResult> VerifyAsync(string jwt, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        string headerJson, payloadJson;
        byte[] signature;
        byte[] signingInput;

        try
        {
            (headerJson, payloadJson, signature) = CredentialJwtBuilder.Decompose(jwt);
            signingInput = CredentialJwtBuilder.SigningInputBytes(jwt);
        }
        catch (Exception ex)
        {
            return new CredentialVerifyResult(false, $"Malformed JWT: {ex.Message}", null, null);
        }

        JsonObject header;
        try
        {
            header = JsonNode.Parse(headerJson) as JsonObject
                ?? throw new InvalidOperationException("Header is not a JSON object.");
        }
        catch (Exception ex)
        {
            return new CredentialVerifyResult(false, $"Header parse error: {ex.Message}", headerJson, payloadJson);
        }

        var alg = header["alg"]?.GetValue<string>();
        var kid = header["kid"]?.GetValue<string>();

        if (string.IsNullOrEmpty(alg) || string.IsNullOrEmpty(kid))
            return new CredentialVerifyResult(false, "Header missing alg or kid.", headerJson, payloadJson);

        if (!alg.Equals("EdDSA", StringComparison.Ordinal))
            return new CredentialVerifyResult(false, $"Phase A verifier supports EdDSA only, got '{alg}'.", headerJson, payloadJson);

        // kid format: did:method:id#fragment — issuer DID is everything before #.
        var hashIdx = kid.IndexOf('#');
        if (hashIdx < 0)
            return new CredentialVerifyResult(false, "kid is missing fragment.", headerJson, payloadJson);
        var issuerDid = kid[..hashIdx];

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var doc = await db.DidDocuments
            .Include(d => d.VerificationMethods)
            .FirstOrDefaultAsync(d => d.Did == issuerDid, ct);

        if (doc == null)
            return new CredentialVerifyResult(false, $"Unknown issuer DID: {issuerDid}", headerJson, payloadJson);
        if (doc.Deactivated)
            return new CredentialVerifyResult(false, $"Issuer DID is deactivated: {issuerDid}", headerJson, payloadJson);

        var vm = doc.VerificationMethods.FirstOrDefault(v => v.MethodId == kid);
        if (vm == null)
            return new CredentialVerifyResult(false, $"Verification method {kid} not found on issuer.", headerJson, payloadJson);

        if (!vm.KeyAlgorithm.Equals("Ed25519", StringComparison.OrdinalIgnoreCase))
            return new CredentialVerifyResult(false, $"Phase A verifier supports Ed25519 only, got '{vm.KeyAlgorithm}'.", headerJson, payloadJson);

        byte[] publicKeyBytes;
        try
        {
            publicKeyBytes = DecodeEd25519FromMultibase(vm.PublicKeyMultibase);
        }
        catch (Exception ex)
        {
            return new CredentialVerifyResult(false, $"Public key decode error: {ex.Message}", headerJson, payloadJson);
        }

        var verifier = new Ed25519Signer();
        verifier.Init(forSigning: false, new Ed25519PublicKeyParameters(publicKeyBytes, 0));
        verifier.BlockUpdate(signingInput, 0, signingInput.Length);
        var ok = verifier.VerifySignature(signature);

        if (!ok)
            return new CredentialVerifyResult(false, "Signature did not verify.", headerJson, payloadJson);

        if (await ProblemWithContentAsync(db, doc.Id, issuerDid, payloadJson, ct) is { } problem)
            return new CredentialVerifyResult(false, problem, headerJson, payloadJson);

        return new CredentialVerifyResult(true, "Verified.", headerJson, payloadJson);
    }

    private static byte[] DecodeEd25519FromMultibase(string multibase)
    {
        if (string.IsNullOrEmpty(multibase) || multibase[0] != 'z')
            throw new FormatException("publicKeyMultibase must start with 'z'.");
        var decoded = Base58.Bitcoin.Decode(multibase.AsSpan(1)).ToArray();
        if (decoded.Length != 34 || decoded[0] != 0xED || decoded[1] != 0x01)
            throw new FormatException("Not an Ed25519 multicodec multibase.");
        return decoded[2..];
    }

    /// <summary>What is wrong with a credential whose signature is good, or null.</summary>
    private static async Task<string?> ProblemWithContentAsync(
        SigyllDbContext db, int issuerDocumentId, string issuerDid, string payloadJson, CancellationToken ct)
    {
        JsonDocument payload;
        try
        {
            payload = JsonDocument.Parse(payloadJson);
        }
        catch (JsonException ex)
        {
            return $"Payload parse error: {ex.Message}";
        }

        using (payload)
        {
            var root = payload.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return "Payload is not a JSON object.";

            // The key that signed belongs to the DID in the header; the credential must claim no other issuer.
            if (Text(root, "iss") != issuerDid)
                return $"The credential names the issuer '{Text(root, "iss")}', and was signed by {issuerDid}.";

            if (!TryGetTime(root, "nbf", out var notBefore) || !TryGetTime(root, "exp", out var expiry))
                return "The credential's dates (nbf, exp) could not be read.";
            var now = DateTimeOffset.UtcNow;
            if (now < notBefore)
                return $"Credential is not valid before {notBefore:O}";
            if (now > expiry)
                return $"Credential expired at {expiry:O}";

            var credentialId = Text(root, "jti");
            var revoked = await db.IssuedCredentials.AsNoTracking()
                .Where(c => c.IssuerDidDocumentId == issuerDocumentId && c.CredentialId == credentialId && c.Revoked)
                .Select(c => new { c.RevokedAt }).FirstOrDefaultAsync(ct);
            return revoked is null ? null : $"Credential was revoked at {revoked.RevokedAt:O}";
        }

        static string? Text(JsonElement root, string name) =>
            root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }

    /// <summary>Reads an optional date (seconds since 1970). False when it is there and is no date; null when it is not there.</summary>
    private static bool TryGetTime(JsonElement root, string name, out DateTimeOffset? time)
    {
        time = null;
        if (!root.TryGetProperty(name, out var value))
            return true;
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetDouble(out var seconds)
            || !(Math.Abs(seconds) <= DateTimeOffset.MaxValue.ToUnixTimeSeconds()))
            return false;
        time = DateTimeOffset.UnixEpoch.AddSeconds(Math.Max(seconds, DateTimeOffset.MinValue.ToUnixTimeSeconds()));
        return true;
    }
}
