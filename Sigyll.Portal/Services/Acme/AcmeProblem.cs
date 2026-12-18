#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json.Nodes;

namespace Sigyll.Portal.Services.Acme;

/// <summary>An ACME error (RFC 8555 section 6.7), sent as an RFC 7807 problem document.</summary>
public sealed class AcmeProblemException(string type, string detail, int status = StatusCodes.Status400BadRequest)
    : Exception(detail)
{
    public const string Prefix = "urn:ietf:params:acme:error:";

    /// <summary>The error name after <c>urn:ietf:params:acme:error:</c>, such as <c>badNonce</c>.</summary>
    public string Type { get; } = type;
    public int Status { get; } = status;

    /// <summary>Per-identifier problems (RFC 8555 section 6.7.1).</summary>
    public List<(string Identifier, string Type, string Detail)> Subproblems { get; } = [];

    /// <summary>Response headers that go with this problem, such as <c>Retry-After</c>.</summary>
    public Dictionary<string, string> Headers { get; } = [];

    /// <summary>Further members of the problem document, such as <c>algorithms</c> for badSignatureAlgorithm.</summary>
    public Dictionary<string, JsonNode> Extensions { get; } = [];

    public JsonObject ToJson()
    {
        var problem = AcmeProblem.Json(Type, Message, Status, Subproblems);
        foreach (var (name, value) in Extensions)
            problem[name] = value.DeepClone();
        return problem;
    }
}

public static class AcmeProblem
{
    public const string ContentType = "application/problem+json";

    public static JsonObject Json(
        string type, string detail, int? status = null,
        IEnumerable<(string Identifier, string Type, string Detail)>? subproblems = null)
    {
        var problem = new JsonObject
        {
            ["type"] = AcmeProblemException.Prefix + type,
            ["detail"] = detail,
        };
        if (status is not null)
            problem["status"] = status;
        var subs = subproblems?.ToList();
        if (subs is { Count: > 0 })
            problem["subproblems"] = new JsonArray(subs.Select(s => (JsonNode)new JsonObject
            {
                ["type"] = AcmeProblemException.Prefix + s.Type,
                ["detail"] = s.Detail,
                ["identifier"] = new JsonObject { ["type"] = "dns", ["value"] = s.Identifier },
            }).ToArray());
        return problem;
    }

    public static AcmeProblemException Malformed(string detail) => new("malformed", detail);
    public static AcmeProblemException BadNonce(string detail) => new("badNonce", detail);
    public static AcmeProblemException Unauthorized(string detail) =>
        new("unauthorized", detail, StatusCodes.Status403Forbidden);
    public static AcmeProblemException NotFound(string what) =>
        new("malformed", $"No such {what}.", StatusCodes.Status404NotFound);
    public static AcmeProblemException ServerInternal(string detail) =>
        new("serverInternal", detail, StatusCodes.Status500InternalServerError);
}
