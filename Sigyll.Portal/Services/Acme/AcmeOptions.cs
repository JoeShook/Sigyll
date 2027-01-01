#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Portal.Services.Acme;

/// <summary>Settings for the ACME server (configuration section <c>Acme</c>). The server is off unless
/// <see cref="Enabled"/> is true.</summary>
public class AcmeOptions
{
    public const string Section = "Acme";

    /// <summary>Turns the ACME endpoints on. Off by default: every <c>/acme</c> path answers 404.</summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// The public origin clients reach the portal at, such as <c>https://portal.example.org</c>. Every URL the
    /// server hands out, and the URL each signed request must name, is built from it. When empty it is the portal's
    /// public address (<see cref="PublicAddress"/>), which is right unless ACME has an address of its own.
    /// </summary>
    public string? BaseUrl { get; set; }

    /// <summary>A new account must carry an external account binding made with a credential the portal issued.
    /// Turn off only for tests and development.</summary>
    public bool RequireExternalAccountBinding { get; set; } = true;

    /// <summary>The trust domain ACME certificates are issued under, by its id (<c>td_...</c>): the CA's admin app
    /// shows it on the trust domain's page, with a copy button. The id holds whatever the trust domain is called.</summary>
    public string? TrustDomainId { get; set; }

    /// <summary>The certificate profile ACME certificates are issued with, by its id (<c>prof_...</c>): the copy
    /// button beside the profile's name in the CA's admin app. It must be a server profile that allows automatic
    /// issuance.</summary>
    public string? ProfileId { get; set; }

    /// <summary>How long a nonce can be used after it is handed out.</summary>
    public int NonceLifetimeMinutes { get; set; } = 15;

    /// <summary>How long a client has to complete an order's authorizations and finalize it.</summary>
    public int OrderLifetimeHours { get; set; } = 24;

    /// <summary>How long a new external account credential can be bound, unless the caller says otherwise.</summary>
    public int ExternalAccountKeyLifetimeDays { get; set; } = 7;

    /// <summary>Most DNS names in one order.</summary>
    public int MaxIdentifiersPerOrder { get; set; } = 25;

    /// <summary>Most unfinished (pending, ready or processing) orders one account may hold.</summary>
    public int MaxOpenOrdersPerAccount { get; set; } = 50;

    /// <summary>
    /// Most refusals recorded in the audit trail for one account in an hour. Further ones in that hour are refused
    /// the same way and go to the log only, so an account cannot fill the trail by asking again and again.
    /// </summary>
    public int MaxRefusalRecordsPerAccountPerHour { get; set; } = 20;

    /// <summary>Largest request body read, in bytes.</summary>
    public int MaxRequestBytes { get; set; } = 64 * 1024;

    public Http01Options Http01 { get; set; } = new();

    /// <summary>How the server fetches an http-01 challenge response from the host being validated.</summary>
    public class Http01Options
    {
        /// <summary>Lets the validated name resolve to loopback and private addresses. For tests and development
        /// only; link-local, multicast and unspecified addresses stay refused.</summary>
        public bool AllowPrivateAddresses { get; set; }

        /// <summary>Seconds allowed for each request, connection included.</summary>
        public int TimeoutSeconds { get; set; } = 10;

        /// <summary>Largest response body read, in bytes. A key authorization is under 100.</summary>
        public int MaxResponseBytes { get; set; } = 2048;

        /// <summary>Redirects followed. Each must stay on plain HTTP and port 80.</summary>
        public int MaxRedirects { get; set; } = 2;
    }
}
