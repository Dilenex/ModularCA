using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Shared.Models.Config;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The test email is refused, with the reason the notification page shows, whenever it would
/// send nothing; it used to answer "sent" while email was off.
/// </summary>
public class NotificationTestEmailTests
{
    private static EmailConfig Email(bool enabled = true, string host = "smtp.example.com", string recipients = "ops@example.com") =>
        new() { Enabled = enabled, SmtpHost = host, AdminRecipients = recipients };

    [Fact]
    public void Each_reason_nothing_would_be_sent_is_named()
    {
        Assert.StartsWith("Email is off", EmailService.TestRefusal(Email(enabled: false)));
        Assert.StartsWith("Email has no SMTP server", EmailService.TestRefusal(Email(host: " ")));
        Assert.StartsWith("Email has no admin recipient", EmailService.TestRefusal(Email(recipients: " , ")));
        Assert.Null(EmailService.TestRefusal(Email()));
    }

    [Fact]
    public async Task The_test_send_throws_where_an_ordinary_send_returns_quietly()
    {
        var config = new SystemConfig { Email = Email(enabled: false) };
        var service = new EmailService(config, NullLogger<EmailService>.Instance);

        await service.SendToAdminsAsync("s", "b");
        var refused = await Assert.ThrowsAsync<InvalidOperationException>(() => service.SendTestToAdminsAsync("s", "b"));
        Assert.StartsWith("Email is off", refused.Message);
    }
}
