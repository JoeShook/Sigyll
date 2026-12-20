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
using System.Net.Sockets;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Sigyll.Portal.Data;
using Sigyll.Portal.Services.Email;

namespace Sigyll.Portal.Integration.Tests;

/// <summary>The portal's account mail, sent to a stand-in mail server on this machine.</summary>
public class PortalEmailTests
{
    private static readonly PortalUser User = new() { UserName = "pat@requester.example", Email = "pat@requester.example" };

    [Fact]
    public async Task ConfirmationLink_IsHandedToTheMailServer_AsTextAndHtml()
    {
        await using var server = new StandInMailServer();
        var sender = Sender(server.Port);

        // The pages encode the link for HTML before handing it over.
        await sender.SendConfirmationLinkAsync(User, "pat@requester.example",
            "https://portal.example/Account/ConfirmEmail?userId=7&amp;code=abc");

        var mail = await server.NextMessageAsync();
        mail.From.ShouldBe("<no-reply@portal.example>");
        mail.To.ShouldBe(["<pat@requester.example>"]);
        var message = MimeKit.MimeMessage.Load(new MemoryStream(Encoding.ASCII.GetBytes(mail.Data)));
        message.Subject.ShouldBe("Confirm your email address");
        message.From.ToString().ShouldBe("\"Sigyll Portal\" <no-reply@portal.example>");
        message.TextBody!.ShouldContain("https://portal.example/Account/ConfirmEmail?userId=7&code=abc");
        message.HtmlBody!.ShouldContain("href=\"https://portal.example/Account/ConfirmEmail?userId=7&amp;code=abc\"");
    }

    [Fact]
    public async Task PasswordResetLink_IsHandedToTheMailServer()
    {
        await using var server = new StandInMailServer();

        await Sender(server.Port).SendPasswordResetLinkAsync(User, "pat@requester.example",
            "https://portal.example/Account/ResetPassword?code=xyz");

        var mail = await server.NextMessageAsync();
        var message = MimeKit.MimeMessage.Load(new MemoryStream(Encoding.ASCII.GetBytes(mail.Data)));
        message.Subject.ShouldBe("Reset your password");
        message.TextBody!.ShouldContain("https://portal.example/Account/ResetPassword?code=xyz");
    }

    [Fact]
    public async Task AMailServerThatIsDown_DoesNotFailThePage()
    {
        int port;
        await using (var server = new StandInMailServer())
            port = server.Port;   // closed again: nothing listens here

        await Should.NotThrowAsync(() => Sender(port).SendConfirmationLinkAsync(User, "pat@requester.example", "https://portal.example/x"));
    }

    [Fact]
    public void Settings_AreCheckedAtStartUp()
    {
        new PortalEmailOptions().Problems(development: false).ShouldBeEmpty();   // no mail server: nothing to check

        var good = new PortalEmailOptions { Host = "mail.example", FromAddress = "no-reply@portal.example", Username = "u", Password = "p" };
        good.Problems(development: false).ShouldBeEmpty();

        new PortalEmailOptions { Host = "mail.example" }.Problems(false).ShouldContain(p => p.Contains("FromAddress"));
        new PortalEmailOptions { Host = "mail.example", FromAddress = "a@b.example", Username = "u" }
            .Problems(false).ShouldContain(p => p.Contains("Username and Password"));

        var open = new PortalEmailOptions { Host = "mail.example", FromAddress = "a@b.example", Security = PortalEmailSecurity.None };
        open.Problems(development: false).ShouldContain(p => p.Contains("Security"));
        open.Problems(development: true).ShouldBeEmpty();
    }

    private static SmtpEmailSender Sender(int port) => new(
        Options.Create(new PortalEmailOptions
        {
            Host = "127.0.0.1",
            Port = port,
            Security = PortalEmailSecurity.None,
            FromAddress = "no-reply@portal.example",
            TimeoutSeconds = 5,
        }),
        NullLogger<SmtpEmailSender>.Instance);

    private sealed record ReceivedMail(string From, List<string> To, string Data);

    /// <summary>Speaks just enough SMTP to take one message at a time.</summary>
    private sealed class StandInMailServer : IAsyncDisposable
    {
        private readonly TcpListener listener = new(IPAddress.Loopback, 0);
        private readonly TaskCompletionSource<ReceivedMail> received = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly CancellationTokenSource stop = new();

        public StandInMailServer()
        {
            listener.Start();
            Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            _ = ServeAsync();
        }

        public int Port { get; }

        public Task<ReceivedMail> NextMessageAsync() => received.Task.WaitAsync(TimeSpan.FromSeconds(10));

        private async Task ServeAsync()
        {
            try
            {
                using var client = await listener.AcceptTcpClientAsync(stop.Token);
                await using var stream = client.GetStream();
                using var reader = new StreamReader(stream, Encoding.ASCII);
                await using var writer = new StreamWriter(stream, Encoding.ASCII) { NewLine = "\r\n", AutoFlush = true };

                string from = "";
                var to = new List<string>();
                await writer.WriteLineAsync("220 stand-in ESMTP");
                while (await reader.ReadLineAsync(stop.Token) is { } line)
                {
                    if (line.StartsWith("EHLO", StringComparison.OrdinalIgnoreCase) || line.StartsWith("HELO", StringComparison.OrdinalIgnoreCase))
                        await writer.WriteLineAsync("250 stand-in");
                    else if (line.StartsWith("MAIL FROM:", StringComparison.OrdinalIgnoreCase))
                    {
                        from = line["MAIL FROM:".Length..].Split(' ')[0];
                        await writer.WriteLineAsync("250 OK");
                    }
                    else if (line.StartsWith("RCPT TO:", StringComparison.OrdinalIgnoreCase))
                    {
                        to.Add(line["RCPT TO:".Length..].Split(' ')[0]);
                        await writer.WriteLineAsync("250 OK");
                    }
                    else if (line.Equals("DATA", StringComparison.OrdinalIgnoreCase))
                    {
                        await writer.WriteLineAsync("354 go ahead");
                        var data = new StringBuilder();
                        while (await reader.ReadLineAsync(stop.Token) is { } dataLine && dataLine != ".")
                            data.Append(dataLine.StartsWith("..", StringComparison.Ordinal) ? dataLine[1..] : dataLine).Append("\r\n");
                        await writer.WriteLineAsync("250 queued");
                        received.TrySetResult(new ReceivedMail(from, to, data.ToString()));
                    }
                    else if (line.Equals("QUIT", StringComparison.OrdinalIgnoreCase))
                    {
                        await writer.WriteLineAsync("221 bye");
                        break;
                    }
                    else
                        await writer.WriteLineAsync("250 OK");
                }
            }
            catch (Exception ex)
            {
                received.TrySetException(ex);
            }
        }

        public ValueTask DisposeAsync()
        {
            stop.Cancel();
            listener.Stop();
            return ValueTask.CompletedTask;
        }
    }
}
