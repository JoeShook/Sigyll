#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Portal.Services.Email;

/// <summary>
/// Where the portal sends its mail (<c>Portal:Email</c>): any mail server that takes authenticated SMTP, whether a
/// mail provider's or one's own. With no <see cref="Host"/> the portal sends nothing.
/// </summary>
public sealed class PortalEmailOptions
{
    public const string Section = "Portal:Email";

    /// <summary>The mail server's host name. Empty: no mail is sent.</summary>
    public string? Host { get; set; }

    /// <summary>587 for STARTTLS (the default), 465 for TLS from the first byte.</summary>
    public int Port { get; set; } = 587;

    /// <summary>How the connection is protected.</summary>
    public PortalEmailSecurity Security { get; set; } = PortalEmailSecurity.StartTls;

    /// <summary>The account to sign in to the mail server with. Empty: no sign-in (a relay that trusts this host).</summary>
    public string? Username { get; set; }

    /// <summary>That account's password or API key, from the deployment's secret store.</summary>
    public string? Password { get; set; }

    /// <summary>The address mail comes from, e.g. <c>no-reply@portal.example</c>.</summary>
    public string? FromAddress { get; set; }

    /// <summary>The name shown beside <see cref="FromAddress"/>.</summary>
    public string FromName { get; set; } = "Sigyll Portal";

    /// <summary>How long one message may take to hand over, in seconds.</summary>
    public int TimeoutSeconds { get; set; } = 15;

    public bool IsConfigured => !string.IsNullOrWhiteSpace(Host);

    /// <summary>What is wrong with these settings, or nothing. Checked at start-up so a mistake shows there, not at the first message.</summary>
    public IEnumerable<string> Problems(bool development)
    {
        if (!IsConfigured) yield break;
        if (string.IsNullOrWhiteSpace(FromAddress) || !MimeKit.MailboxAddress.TryParse(FromAddress, out _))
            yield return $"{Section}:FromAddress must be an email address.";
        if (Port is < 1 or > 65535)
            yield return $"{Section}:Port must be between 1 and 65535.";
        if (string.IsNullOrWhiteSpace(Username) != string.IsNullOrWhiteSpace(Password))
            yield return $"{Section}:Username and Password go together: set both or neither.";
        if (Security == PortalEmailSecurity.None && !development)
            yield return $"{Section}:Security is None: mail, and the links in it, would cross the network unprotected. Use StartTls or Tls.";
    }
}

public enum PortalEmailSecurity
{
    /// <summary>Upgrade to TLS after connecting, and refuse to go on if the server can't.</summary>
    StartTls,
    /// <summary>TLS from the first byte.</summary>
    Tls,
    /// <summary>No protection. Development only.</summary>
    None,
}
