#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Services;

/// <summary>
/// The words and the tone the portal's pages use for where a request or a certificate stands, in one place so
/// every page says the same thing. A tone is the last part of a <c>state-*</c> class in look.css.
/// </summary>
public static class RequestWording
{
    public const string Good = "good";
    public const string Warn = "warn";
    public const string Bad = "bad";
    public const string Quiet = "quiet";

    /// <summary>A subject as a page shows it: a certificate may have none, and says so instead of leaving a gap.</summary>
    public static string Subject(string? subject) => string.IsNullOrWhiteSpace(subject) ? "(no subject)" : subject;

    public static string Label(RequestStatus status) => status switch
    {
        RequestStatus.Draft => "Draft",
        RequestStatus.Submitted or RequestStatus.PolicyEvaluated => "Received",
        RequestStatus.PendingValidation => "Needs domain proof",
        RequestStatus.Validated => "Domain proved",
        RequestStatus.PendingRaApproval => "Waiting for review",
        RequestStatus.Approved => "Approved",
        RequestStatus.Rejected => "Refused",
        RequestStatus.Issuing => "Being issued",
        RequestStatus.Issued => "Issued",
        RequestStatus.Failed => "Failed",
        RequestStatus.Closed => "Closed",
        RequestStatus.Revoked => "Revoked",
        _ => status.ToString(),
    };

    public static string Tone(RequestStatus status) => status switch
    {
        RequestStatus.Issued => Good,
        RequestStatus.Failed or RequestStatus.Rejected or RequestStatus.Revoked => Bad,
        RequestStatus.PendingRaApproval or RequestStatus.PendingValidation => Warn,
        _ => Quiet,
    };

    /// <summary>True when the next step is the requester's own, not a reviewer's or the CA's.</summary>
    public static bool WaitsOnRequester(RequestStatus status) => status is RequestStatus.PendingValidation or RequestStatus.Draft;

    /// <summary>One line on what happens next, for a request that is still under way.</summary>
    public static string Next(RequestStatus status) => status switch
    {
        RequestStatus.Draft => "Not sent yet.",
        RequestStatus.PendingValidation => "Show that the domain is yours, then it is issued.",
        RequestStatus.PendingRaApproval => "A reviewer has to approve it. Nothing for you to do.",
        RequestStatus.Approved or RequestStatus.Validated or RequestStatus.Issuing => "The CA is issuing it.",
        _ => "The portal is working on it.",
    };

    public static string Label(CertificateState state) => state switch
    {
        CertificateState.InUse => "In use",
        CertificateState.ExpiresSoon => "Expires soon",
        CertificateState.Expired => "Expired",
        CertificateState.Revoked => "Revoked",
        _ => state.ToString(),
    };

    public static string Tone(CertificateState state) => state switch
    {
        CertificateState.InUse => Good,
        CertificateState.ExpiresSoon => Warn,
        _ => Bad,
    };

    /// <summary>"Expires 4 Mar 2027 (in 12 days)", "Expired 4 Mar 2026", or "Revoked".</summary>
    public static string Ends(MyCertificate certificate, DateTime utcNow)
    {
        if (certificate.Revoked) return "Revoked";
        if (certificate.NotAfter is not { } end) return "End date not known";
        var date = end.ToString("d MMM yyyy");
        if (end <= utcNow) return $"Expired {date}";
        var days = certificate.DaysLeftAt(utcNow) ?? 0;
        return days switch
        {
            0 => $"Expires {date} (today)",
            1 => $"Expires {date} (tomorrow)",
            <= 90 => $"Expires {date} (in {days} days)",
            _ => $"Expires {date}",
        };
    }
}
