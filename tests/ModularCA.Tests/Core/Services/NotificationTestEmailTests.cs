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
    private static EmailConfig Email(bool enabled = true, string host = "smtp.example.com", string recipients = "ops@example.com", string from = "pki@corp.example.test") =>
        new() { Enabled = enabled, SmtpHost = host, AdminRecipients = recipients, FromAddress = from };

    [Fact]
    public void Each_reason_nothing_would_be_sent_is_named()
    {
        Assert.StartsWith("Email is off", EmailService.TestRefusal(Email(enabled: false)));
        Assert.StartsWith("Email has no SMTP server", EmailService.TestRefusal(Email(host: " ")));
        Assert.StartsWith("Email has no From address", EmailService.TestRefusal(Email(from: "")));
        Assert.StartsWith("Email has no admin recipient", EmailService.TestRefusal(Email(recipients: " , ")));
        Assert.Null(EmailService.TestRefusal(Email()));
    }

    [Theory]
    [InlineData("", null)]
    [InlineData("   ", null)]
    [InlineData("ca@example.com", "ca@example.com")]
    [InlineData(" pki@corp.example.test ", "pki@corp.example.test")]
    public void A_stored_From_address_is_kept_the_old_default_included(string stored, string? effective)
    {
        Assert.Equal(effective, EmailService.FromAddressOf(new EmailConfig { FromAddress = stored }));
    }

    [Theory]
    [InlineData(true, "smtp.example.test", "pki@example.test", true)]
    [InlineData(false, "smtp.example.test", "pki@example.test", false)]
    [InlineData(true, " ", "pki@example.test", false)]
    [InlineData(true, "smtp.example.test", "", false)]
    public void Email_can_send_only_when_on_with_a_server_and_a_From_address(bool enabled, string host, string from, bool expected)
    {
        Assert.Equal(expected, EmailService.CanSend(Email(enabled: enabled, host: host, from: from)));
    }

    [Fact]
    public async Task With_no_From_address_the_test_send_says_what_to_do_and_an_ordinary_send_sends_nothing()
    {
        var config = new SystemConfig { Email = Email(from: "") };
        var service = new EmailService(config, NullLogger<EmailService>.Instance);

        await service.SendToAdminsAsync("s", "b");
        var refused = await Assert.ThrowsAsync<InvalidOperationException>(() => service.SendTestToAdminsAsync("s", "b"));
        Assert.Contains("From address", refused.Message);
        Assert.Contains("Notifications, Delivery, Email", refused.Message);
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
