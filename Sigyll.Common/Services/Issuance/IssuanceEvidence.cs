#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Common.Services.Issuance;

/// <summary>The ways an end-entity certificate comes to be asked for. Every one passes <see cref="IssuanceGate"/>.</summary>
public enum IssuanceRoute
{
    /// <summary>An operator on the admin site.</summary>
    Operator,

    /// <summary>A person's request in the portal, issued on its own or after staff approved it.</summary>
    PortalRequest,

    /// <summary>An ACME order at the portal.</summary>
    Acme,

    /// <summary>An order from an API client of the portal.</summary>
    ApiOrder,

    /// <summary>An API client of the portal renewing a certificate it holds.</summary>
    ApiRenewal,

    /// <summary>
    /// A certificate a recipe lists, made when an API client runs the recipe. The recipe says which certificates
    /// and how each is made; their names are the client's own, as on an order.
    /// </summary>
    Recipe,
}

/// <summary>
/// What stands behind an order: the route it came by, who asked, and on whose word its names and its exchange
/// purposes are taken. Every member is required, so an order cannot be built without saying each, and none has a
/// value that means "not checked".
/// </summary>
public sealed class IssuanceEvidence
{
    public required IssuanceRoute Route { get; init; }

    /// <summary>Who asked, as the audit trail will name them.</summary>
    public required string Requester { get; init; }

    public required NameAuthority Names { get; init; }

    public required PurposeAuthority Purposes { get; init; }

    /// <summary>An operator's own order on the admin site: the names and purposes are the operator's decision.</summary>
    public static IssuanceEvidence ByOperator(string operatorName) => new()
    {
        Route = IssuanceRoute.Operator,
        Requester = operatorName,
        Names = new NameAuthority.Operator(),
        Purposes = new PurposeAuthority.Operator(),
    };

    /// <summary>One line for the audit trail.</summary>
    public string Describe() =>
        $"route {RouteName(Route)}; asked by {Requester.Trim()}; names {Names.Describe()}; exchange purposes {Purposes.Describe()}";

    /// <summary>The route as the audit trail and the docs name it.</summary>
    public static string RouteName(IssuanceRoute route) => route switch
    {
        IssuanceRoute.Operator => "operator",
        IssuanceRoute.PortalRequest => "portal-request",
        IssuanceRoute.Acme => "acme",
        IssuanceRoute.ApiOrder => "api-order",
        IssuanceRoute.ApiRenewal => "api-renewal",
        IssuanceRoute.Recipe => "recipe",
        _ => route.ToString(),
    };
}

/// <summary>On whose word the names in an order (its SANs) are taken to be the requester's to have.</summary>
public abstract record NameAuthority
{
    private NameAuthority() { }

    public abstract string Describe();

    /// <summary>An operator typed them on the admin site.</summary>
    public sealed record Operator : NameAuthority
    {
        public override string Describe() => "by the operator's decision";
    }

    /// <summary>The portal proved control of these DNS names. Every DNS name in the order must be one of them.</summary>
    public sealed record DomainValidation(IReadOnlyCollection<string> ValidatedDnsNames) : NameAuthority
    {
        public override string Describe() => "by domain validation";
    }

    /// <summary>
    /// Registration Authority staff approved the request that carries them, with the subject they were shown
    /// (an X.500 name; empty for none). The certificate's subject must be that one.
    /// </summary>
    public sealed record StaffApproval(string Reference, string ApprovedSubject) : NameAuthority
    {
        public override string Describe() => $"by staff approval {Reference.Trim()}";
    }

    /// <summary>
    /// Staff granted the API client the trust domain and the profile or recipe, and the names it may ask for; the
    /// portal holds the client to that grant. Ownership of a name is accepted on the grant, not proven.
    /// </summary>
    public sealed record StaffGrant(string Client) : NameAuthority
    {
        public override string Describe() => $"by the staff grant to API client {Client.Trim()}";
    }
}

/// <summary>On whose word an exchange purpose in a name is allowed.</summary>
public abstract record PurposeAuthority
{
    private PurposeAuthority() { }

    public abstract string Describe();

    /// <summary>An operator typed the name on the admin site.</summary>
    public sealed record Operator : PurposeAuthority
    {
        public override string Describe() => "by the operator's decision";
    }

    /// <summary>
    /// The codes the subscriber is authorized for, as the portal holds them; empty for none. A name may carry
    /// only these.
    /// </summary>
    public sealed record Subscriber(IReadOnlyCollection<string> AuthorizedCodes) : PurposeAuthority
    {
        public override string Describe()
        {
            // Only what reads as a code is written to the audit trail; the list comes from the portal.
            var codes = AuthorizedCodes.Select(Sigyll.Contracts.ExchangePurposeSan.Normalize).OfType<string>()
                .Order(StringComparer.Ordinal).ToList();
            return codes.Count == 0 ? "none authorized" : $"authorized for {string.Join(", ", codes)}";
        }
    }
}
