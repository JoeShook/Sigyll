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
using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using MimeKit;
using Sigyll.Portal.Data;

namespace Sigyll.Portal.Services.Email;

/// <summary>
/// Sends the portal's account mail (confirm an address, reset a password) through the mail server in
/// <see cref="PortalEmailOptions"/>. A message that can't be handed over is logged and dropped: the pages that send
/// one say the same thing whether or not the address has an account, and each offers a way to ask again.
/// </summary>
public sealed class SmtpEmailSender(IOptions<PortalEmailOptions> options, ILogger<SmtpEmailSender> logger)
    : IEmailSender<PortalUser>, ISignInCodeMailer
{
    private readonly PortalEmailOptions options = options.Value;

    // The pages hand over each link already encoded for HTML.
    public Task SendConfirmationLinkAsync(PortalUser user, string email, string confirmationLink) =>
        SendAsync(email, "Confirm your email address",
            "Confirm this email address to finish setting up your account.",
            "Confirm email address", confirmationLink,
            "If you did not create an account, ignore this message.");

    public Task SendPasswordResetLinkAsync(PortalUser user, string email, string resetLink) =>
        SendAsync(email, "Reset your password",
            "A password reset was asked for on your account.",
            "Reset password", resetLink,
            "If you did not ask for this, ignore this message: your password stays as it is.");

    public Task SendPasswordResetCodeAsync(PortalUser user, string email, string resetCode) =>
        SendAsync(email, "Reset your password",
            $"A password reset was asked for on your account. Your reset code is: {resetCode}",
            null, null,
            "If you did not ask for this, ignore this message: your password stays as it is.");

    public Task<bool> SendSignInCodeAsync(PortalUser user, string email, string code) =>
        SendAsync(email, "Your sign-in code",
            $"Your sign-in code is: {code}",
            null, null,
            "It works for a few minutes. If you are not signing in, someone has your password: change it.");

    /// <summary>Builds one message: a plain-text part and the same in HTML.</summary>
    public MimeMessage Compose(string to, string subject, string lead, string? linkText, string? encodedLink, string closing)
    {
        var message = new MimeMessage();
        message.From.Add(new MailboxAddress(options.FromName, options.FromAddress));
        message.To.Add(MailboxAddress.Parse(to));
        message.Subject = subject;

        var link = encodedLink is null ? null : WebUtility.HtmlDecode(encodedLink);
        var text = link is null
            ? $"{lead}\r\n\r\n{closing}\r\n"
            : $"{lead}\r\n\r\n{linkText}:\r\n{link}\r\n\r\n{closing}\r\n";
        var html = "<p>" + WebUtility.HtmlEncode(lead) + "</p>"
            + (link is null ? "" : $"<p><a href=\"{WebUtility.HtmlEncode(link)}\">{WebUtility.HtmlEncode(linkText)}</a></p>")
            + "<p>" + WebUtility.HtmlEncode(closing) + "</p>";

        message.Body = new BodyBuilder { TextBody = text, HtmlBody = html }.ToMessageBody();
        return message;
    }

    private async Task<bool> SendAsync(string to, string subject, string lead, string? linkText, string? encodedLink, string closing)
    {
        try
        {
            var message = Compose(to, subject, lead, linkText, encodedLink, closing);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(options.TimeoutSeconds));
            using var client = new SmtpClient();
            client.Timeout = options.TimeoutSeconds * 1000;
            await client.ConnectAsync(options.Host, options.Port, options.Security switch
            {
                PortalEmailSecurity.Tls => SecureSocketOptions.SslOnConnect,
                PortalEmailSecurity.None => SecureSocketOptions.None,
                _ => SecureSocketOptions.StartTls,
            }, timeout.Token);
            if (!string.IsNullOrWhiteSpace(options.Username))
                await client.AuthenticateAsync(options.Username, options.Password, timeout.Token);
            await client.SendAsync(message, timeout.Token);
            await client.DisconnectAsync(true, timeout.Token);
            logger.LogInformation("Sent '{Subject}' mail through {Host}", subject, options.Host);
            return true;
        }
        catch (Exception ex)
        {
            // The address is left out: it is the account's name. The server's answer says what went wrong.
            logger.LogError(ex, "Could not send '{Subject}' mail through {Host}:{Port}", subject, options.Host, options.Port);
            return false;
        }
    }
}
