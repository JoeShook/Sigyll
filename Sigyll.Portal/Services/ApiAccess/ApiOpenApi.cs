#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.OpenApi;
using Microsoft.OpenApi;

namespace Sigyll.Portal.Services.ApiAccess;

/// <summary>A refusal: an RFC 9457 problem (<c>application/problem+json</c>).</summary>
public sealed record ApiProblem
{
    /// <summary><c>urn:sigyll:problem:</c> followed by the <c>code</c>.</summary>
    public required string Type { get; init; }

    /// <summary>One sentence that is the same for every refusal of that code.</summary>
    public required string Title { get; init; }

    /// <summary>The HTTP status.</summary>
    public int Status { get; init; }

    /// <summary>The specifics of this refusal, for people: which name, which limit, the CA's own reason.</summary>
    public string? Detail { get; init; }

    /// <summary>
    /// What to branch on. It does not change between versions, and new codes may be added: treat one you do not
    /// know by its status. The codes: <c>invalid-request</c>, <c>issuance-refused</c>, <c>key-not-allowed</c>,
    /// <c>name-type-not-allowed</c>, <c>recipe-failed</c>, <c>revocation-refused</c> (400); <c>invalid-token</c>, <c>invalid-dpop-proof</c> (401);
    /// <c>client-not-approved</c>, <c>not-granted</c>,
    /// <c>server-made-key-not-allowed</c>, <c>recipe-not-offered</c>, <c>recipe-refused</c>,
    /// <c>organization-required</c>, <c>organization-disabled</c>, <c>owner-not-member</c>,
    /// <c>organization-not-authorized</c> (403);
    /// <c>not-found</c> (404); <c>request-in-progress</c>, <c>p12-not-retained</c>, <c>not-revocable</c>,
    /// <c>entry-gone</c> (409); <c>idempotency-key-reused</c> (422); <c>rate-limited</c> (429);
    /// <c>ca-unavailable</c> (502).
    /// </summary>
    public required string Code { get; init; }

    /// <summary>With <c>p12-not-retained</c>: the certificate the first request made.</summary>
    public string? SerialNumber { get; init; }

    /// <summary>With <c>p12-not-retained</c> for a run of a recipe: the certificates the first request made.</summary>
    public IReadOnlyList<string>? SerialNumbers { get; init; }

    /// <summary>With <c>rate-limited</c> and <c>request-in-progress</c>: the same as the <c>Retry-After</c> header.</summary>
    public long? RetryAfterSeconds { get; init; }
}

/// <summary>What an app posts to the token endpoint, as <c>application/x-www-form-urlencoded</c>.</summary>
public sealed record ApiTokenRequest
{
    /// <summary><c>client_credentials</c>.</summary>
    [JsonPropertyName("grant_type")]
    public required string GrantType { get; init; }

    /// <summary><c>certificates.issue</c>.</summary>
    [JsonPropertyName("scope")]
    public required string Scope { get; init; }

    /// <summary><c>urn:ietf:params:oauth:client-assertion-type:jwt-bearer</c>.</summary>
    [JsonPropertyName("client_assertion_type")]
    public required string ClientAssertionType { get; init; }

    /// <summary>
    /// A JWT the app signs with its registered key. Header: <c>typ</c> <c>client-authentication+jwt</c>, <c>kid</c>
    /// the key id the portal shows for the key, <c>alg</c> the key's algorithm. Claims: <c>iss</c> and <c>sub</c>
    /// the client id, <c>aud</c> the portal's issuer (from <c>/.well-known/oauth-authorization-server</c>),
    /// <c>iat</c>, <c>exp</c> at most five minutes later, and a <c>jti</c> never used before.
    /// </summary>
    [JsonPropertyName("client_assertion")]
    public required string ClientAssertion { get; init; }
}

/// <summary>The token endpoint's answer.</summary>
public sealed record ApiTokenAnswer
{
    /// <summary>The token. Send it as <c>Authorization: DPoP &lt;token&gt;</c> with a new DPoP proof on every call. Do not read it: its form may change.</summary>
    [JsonPropertyName("access_token")]
    public required string AccessToken { get; init; }

    /// <summary><c>DPoP</c>.</summary>
    [JsonPropertyName("token_type")]
    public required string TokenType { get; init; }

    /// <summary>Seconds until the token stops working. Ask for a new one before then; there is no refresh token.</summary>
    [JsonPropertyName("expires_in")]
    public int ExpiresIn { get; init; }

    /// <summary>The scope the token carries.</summary>
    [JsonPropertyName("scope")]
    public string? Scope { get; init; }
}

/// <summary>The token endpoint's refusal (RFC 6749, section 5.2).</summary>
public sealed record ApiTokenRefusal
{
    /// <summary>For example <c>invalid_client</c>, <c>invalid_dpop_proof</c> or <c>unsupported_grant_type</c>.</summary>
    [JsonPropertyName("error")]
    public required string Error { get; init; }

    /// <summary>Why, for people.</summary>
    [JsonPropertyName("error_description")]
    public string? ErrorDescription { get; init; }
}

/// <summary>
/// The OpenAPI document of the certificate API, made from the endpoints and the types they answer with. The portal
/// serves it at <see cref="Path"/>; a copy is kept in <c>Sigyll/docs/portal-api/openapi.json</c>, and a test fails
/// when the two differ.
/// </summary>
public static partial class ApiOpenApi
{
    public const string DocumentName = "v1";
    public const string Path = "/api/v1/openapi.json";
    public const string SecurityScheme = "clientCredentialsWithDpop";

    private const string ProblemJson = "application/problem+json";

    private static readonly string[] Idempotent = ["orderCertificate", "renewCertificate", "runRecipe"];

    public static IServiceCollection AddApiOpenApi(this IServiceCollection services) =>
        services.AddOpenApi(DocumentName, options =>
        {
            options.ShouldInclude = description =>
                description.RelativePath is { } path
                && (path.StartsWith("api/v1/", StringComparison.Ordinal) || path == ApiAccess.TokenPath.TrimStart('/'))
                && path != Path.TrimStart('/');
            // A comment that runs over several lines keeps its line breaks, and those are the build machine's:
            // a description is one paragraph wherever the portal was built.
            options.AddSchemaTransformer((schema, _, _) =>
            {
                Unwrap(schema);
                return Task.CompletedTask;
            });
            options.AddDocumentTransformer(DescribeAsync);
        });

    /// <summary>The document, for anyone: it says nothing a client's developer does not need before registering.</summary>
    public static void MapApiOpenApi(this WebApplication app) =>
        app.MapOpenApi(Path).AllowAnonymous().ExcludeFromDescription();

    /// <summary>The refusals an endpoint may answer with, each an <see cref="ApiProblem"/>.</summary>
    public static TBuilder Refuses<TBuilder>(this TBuilder builder, params int[] statuses) where TBuilder : IEndpointConventionBuilder
    {
        foreach (var status in statuses)
            builder.WithMetadata(new ProducesResponseTypeMetadata(status, typeof(ApiProblem), [ProblemJson]));
        return builder;
    }

    private static async Task DescribeAsync(OpenApiDocument document, OpenApiDocumentTransformerContext context, CancellationToken ct)
    {
        document.Info = new OpenApiInfo
        {
            Title = "Sigyll Portal certificate API",
            Version = "1",
            Description =
                "Lets a registered app ask the portal for certificates, list and renew and revoke its own, and run " +
                "recipes that make a set of test certificates. An app proves itself with a JWT signed by its " +
                "registered key (private_key_jwt), gets a ten minute access token, and sends that token with a DPoP " +
                "proof (RFC 9449) on every call. Every address is under the portal's own: this document names no " +
                "server. The guide, with worked examples and a C# client, is in the Sigyll repository under " +
                "Sigyll/docs/portal-api.",
            License = new OpenApiLicense { Name = "See LICENSE in the Sigyll repository" },
        };
        // The address a document is asked at is not part of the contract.
        document.Servers = [];

        document.Components ??= new OpenApiComponents();
        document.Components.SecuritySchemes ??= new Dictionary<string, IOpenApiSecurityScheme>();
        document.Components.SecuritySchemes[SecurityScheme] = new OpenApiSecurityScheme
        {
            Type = SecuritySchemeType.OAuth2,
            Description =
                "OAuth 2.0 client credentials. The app authenticates at the token endpoint with a signed JWT " +
                "(client_assertion), never a secret, and sends a DPoP proof with that request so the token is bound " +
                "to the proof's key. Each call then carries `Authorization: DPoP <token>` and a `DPoP` header with " +
                "a new proof: `typ` dpop+jwt, the public key as `jwk`, and the claims `htm` (the method), `htu` " +
                "(the address without its query), `iat` (within a minute), `jti` (never used before) and `ath` " +
                "(the base64url SHA-256 of the token). Proofs may be signed with ES256, ES384, ES512, PS256, PS384, " +
                "PS512, RS256, RS384 or RS512.",
            Flows = new OpenApiOAuthFlows
            {
                ClientCredentials = new OpenApiOAuthFlow
                {
                    TokenUrl = new Uri(ApiAccess.TokenPath, UriKind.Relative),
                    Scopes = new Dictionary<string, string>
                    {
                        [ApiAccess.IssueScope] = "Ask for, list, renew and revoke the app's own certificates, and run recipes.",
                    },
                },
            },
        };

        // A run answers with a zip, so nothing refers to the manifest inside it; it is described all the same.
        var manifest = await context.GetOrCreateSchemaAsync(typeof(RecipeManifest), null, ct);
        document.AddComponent(nameof(RecipeManifest), manifest);

        document.Tags = new HashSet<OpenApiTag>
        {
            new() { Name = "Token", Description = "Getting an access token." },
            new() { Name = "Certificates", Description = "Asking for certificates, and listing, renewing and revoking the app's own." },
            new() { Name = "Recipes", Description = "Sets of test certificates, some of them wrong on purpose, made in one request." },
        };

        foreach (var (_, path) in document.Paths)
        {
            foreach (var (_, operation) in path.Operations ?? [])
                Describe(operation, document);
        }
    }

    private static void Describe(OpenApiOperation operation, OpenApiDocument document)
    {
        var token = operation.OperationId == "requestToken";
        operation.Parameters ??= [];
        operation.Parameters.Add(new OpenApiParameter
        {
            Name = Dpop.Name,
            In = ParameterLocation.Header,
            Required = true,
            Description = token
                ? "A DPoP proof for this request, without `ath`. The token is bound to the key that signed it."
                : "A new DPoP proof for this request, signed with the key the token is bound to, with `ath`.",
            Schema = new OpenApiSchema { Type = JsonSchemaType.String },
        });

        if (!token)
        {
            operation.Security =
            [
                new OpenApiSecurityRequirement
                {
                    [new OpenApiSecuritySchemeReference(SecurityScheme, document)] = [ApiAccess.IssueScope],
                },
            ];
        }

        var idempotent = Idempotent.Contains(operation.OperationId);
        if (idempotent)
        {
            operation.Parameters.Add(new OpenApiParameter
            {
                Name = ApiCertificateEndpoints.IdempotencyKeyHeader,
                In = ParameterLocation.Header,
                Required = false,
                Description =
                    "A value of the app's choosing, 1 to 128 printable ASCII characters, that names this request. Sent again with " +
                    "the same body, the request is not carried out twice. Send one with every request that makes " +
                    "certificates.",
                Schema = new OpenApiSchema { Type = JsonSchemaType.String, MaxLength = 128 },
            });
        }

        operation.Responses ??= [];
        if (!token && operation.Responses.TryGetValue("401", out var unauthorized) && unauthorized is OpenApiResponse challenged)
            Header(challenged, "WWW-Authenticate", "A `DPoP` challenge with the `error` and the algorithms a proof may be signed with.", JsonSchemaType.String);
        if (operation.OperationId == "runRecipe" && operation.Responses.TryGetValue("200", out var zip) && zip is OpenApiResponse made)
        {
            made.Content = new Dictionary<string, OpenApiMediaType>
            {
                [System.Net.Mime.MediaTypeNames.Application.Zip] = new()
                {
                    Schema = new OpenApiSchema { Type = JsonSchemaType.String, Format = "binary" },
                },
            };
        }

        var ordered = new OpenApiResponses();
        foreach (var (status, found) in operation.Responses.OrderBy(r => r.Key, StringComparer.Ordinal))
            ordered[status] = found;
        operation.Responses = ordered;

        foreach (var (status, found) in operation.Responses)
        {
            if (found is not OpenApiResponse response)
                continue;
            response.Description = (operation.OperationId, status) switch
            {
                ("requestToken", "200") => "A token, bound to the key of the DPoP proof.",
                ("requestToken", "400") => "The request was refused: `error` says why.",
                ("requestToken", "401") => "The client is not known, or its assertion was refused.",
                ("runRecipe", "200") =>
                    "A zip: one P12 for each certificate, each under the password sent, and a `manifest.json` " +
                    "(the RecipeManifest schema) that describes them all. The zip is not kept: store it.",
                (_, "200") when idempotent =>
                    "The answer to an earlier request with the same idempotency key, given again. Only for a " +
                    "certificate from a CSR: a P12 is not kept, so that request is refused with `p12-not-retained`.",
                (_, "200") => "OK",
                (_, "201") => "The certificate was issued.",
                (_, "400") => "The request was refused as it stands: `code` and `detail` say why.",
                (_, "401") =>
                    "No token, or one that is expired, not the portal's, or sent without a good DPoP proof. " +
                    "`WWW-Authenticate` says which. A token or proof the portal looked at and refused also comes " +
                    "with a problem (`invalid-token` or `invalid-dpop-proof`); a call with no usable token has no body.",
                (_, "403") => "The app may not do this: `code` says why.",
                (_, "404") => "The app has no certificate with this serial number.",
                (_, "409") => "The request cannot be carried out in the state things are in: `code` says why.",
                (_, "422") => "The idempotency key was used before with a different body.",
                (_, "429") => "The app is calling too often, or has had its certificates for now. `Retry-After` says when to try again.",
                (_, "502") => "The CA could not be reached. Nothing was made; try again later.",
                _ => response.Description,
            };

            if (status == "429")
                Header(response, "Retry-After", "Seconds to wait before calling again.", JsonSchemaType.Integer);
            if (idempotent && status == "200" && operation.OperationId != "runRecipe")
                Header(response, ApiCertificateEndpoints.ReplayedHeader, "`true`: this is the answer to an earlier request, given again.", JsonSchemaType.String);
            if (operation.OperationId == "runRecipe" && status == "200")
            {
                Header(response, ApiRecipeEndpoints.RunIdHeader, "The run's number, also in the manifest.", JsonSchemaType.String);
                Header(response, ApiRecipeEndpoints.CompleteHeader,
                    "`true` when every certificate was made as the recipe describes it; the manifest says which were not.", JsonSchemaType.String);
            }
        }
    }

    private static void Unwrap(IOpenApiSchema? schema)
    {
        if (schema is not OpenApiSchema found)
            return;
        if (found.Description is { } said)
            found.Description = LineBreaks().Replace(said, " ").Trim();
        foreach (var property in found.Properties?.Values ?? [])
            Unwrap(property);
    }

    [System.Text.RegularExpressions.GeneratedRegex(@"\s*\r?\n\s*")]
    private static partial System.Text.RegularExpressions.Regex LineBreaks();

    private static void Header(OpenApiResponse response, string name, string description, JsonSchemaType type)
    {
        response.Headers ??= new Dictionary<string, IOpenApiHeader>();
        response.Headers[name] = new OpenApiHeader { Description = description, Schema = new OpenApiSchema { Type = type } };
    }
}
