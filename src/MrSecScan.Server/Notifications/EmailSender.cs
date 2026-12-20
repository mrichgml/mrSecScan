using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.Extensions.Options;
using MimeKit;

namespace MrSecScan.Server.Notifications;

/// <summary>Sends a notification email. Tests replace this with a fake.</summary>
public interface IEmailSender
{
    /// <summary>Sends the message. Does nothing when SMTP is not configured. Throws on failure.</summary>
    Task SendAsync(string subject, string body, CancellationToken cancellationToken);
}

/// <summary>Sends notification email through SMTP with MailKit.</summary>
public sealed class SmtpEmailSender(IOptionsMonitor<NotificationOptions> options) : IEmailSender
{
    public async Task SendAsync(string subject, string body, CancellationToken cancellationToken)
    {
        var smtp = options.CurrentValue.Smtp;
        if (!smtp.IsConfigured)
        {
            return;
        }

        var message = new MimeMessage();
        message.From.Add(MailboxAddress.Parse(smtp.From!));
        foreach (var address in smtp.To.Where(a => !string.IsNullOrWhiteSpace(a)))
        {
            message.To.Add(MailboxAddress.Parse(address.Trim()));
        }

        message.Subject = subject;
        message.Body = new TextPart("plain") { Text = body };

        using var client = new SmtpClient();
        var security = smtp.StartTls ? SecureSocketOptions.StartTls : SecureSocketOptions.None;
        await client.ConnectAsync(smtp.Host!, smtp.Port, security, cancellationToken).ConfigureAwait(false);
        if (!string.IsNullOrWhiteSpace(smtp.Username))
        {
            await client.AuthenticateAsync(smtp.Username, smtp.Password ?? string.Empty, cancellationToken).ConfigureAwait(false);
        }

        await client.SendAsync(message, cancellationToken).ConfigureAwait(false);
        await client.DisconnectAsync(true, cancellationToken).ConfigureAwait(false);
    }
}
