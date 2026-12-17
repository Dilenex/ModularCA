using System.Net.Http.Json;
using System.Text.Json.Serialization;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.Extensions.Logging;
using MimeKit;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Net;

namespace ModularCA.Core.Services;

/// <summary>
/// Sends emails via SMTP or webhook for notifications, alerts, and administrative messages.
/// </summary>
public interface IEmailService
{
    Task SendAsync(string to, string subject, string body, bool isHtml = false);
    Task SendAsync(IEnumerable<string> recipients, string subject, string body, bool isHtml = false);
    Task SendToAdminsAsync(string subject, string body);

    /// <summary>
    /// Sends one message to the admin recipients and lets a failure surface, which every other
    /// send logs and swallows: for the console's test email, which must not say it was sent when
    /// the mail server refused it.
    /// </summary>
    /// <exception cref="InvalidOperationException">Email is off, has no SMTP server, has no From address or has no admin recipient.</exception>
    Task SendTestToAdminsAsync(string subject, string body);
}

public class EmailService : IEmailService
{
    private readonly SystemConfig _config;
    private readonly ILogger<EmailService> _logger;
    private static readonly HttpClient _httpClient = new();
    private readonly TlsObservations? _tls;

    /// <summary>Creates the service over the instance's email settings.</summary>
    /// <param name="config">The settings: the mail server, the sender and how to authenticate.</param>
    /// <param name="logger">The log.</param>
    /// <param name="tls">Where the first mail server connection's TLS session is recorded; null to record none.</param>
    public EmailService(SystemConfig config, ILogger<EmailService> logger, TlsObservations? tls = null)
    {
        _config = config;
        _logger = logger;
        _tls = tls;
    }

    public Task SendAsync(string to, string subject, string body, bool isHtml = false)
    {
        return SendAsync(new[] { to }, subject, body, isHtml);
    }

    public Task SendAsync(IEnumerable<string> recipients, string subject, string body, bool isHtml = false) =>
        SendCoreAsync(recipients, subject, body, isHtml, rethrow: false);

    /// <inheritdoc />
    public Task SendTestToAdminsAsync(string subject, string body)
    {
        if (TestRefusal(_config.Email) is { } refusal)
            throw new InvalidOperationException(refusal);
        return SendCoreAsync(AdminRecipientList(_config.Email), subject, body, isHtml: false, rethrow: true);
    }

    /// <summary>
    /// Why a test email would send nothing, or null when it would be sent: email off, no SMTP
    /// server, no From address (<see cref="FromAddressOf"/>), or no admin recipient. The
    /// notification page shows the same reasons beside its button.
    /// </summary>
    public static string? TestRefusal(EmailConfig email)
    {
        ArgumentNullException.ThrowIfNull(email);
        if (!email.Enabled)
            return "Email is off. Turn it on and save before sending a test.";
        if (string.IsNullOrWhiteSpace(email.SmtpHost))
            return "Email has no SMTP server. Set one and save before sending a test.";
        if (FromAddressOf(email) == null)
            return NoFromAddress;
        if (AdminRecipientList(email).Length == 0)
            return "Email has no admin recipient. Add one and save before sending a test.";
        return null;
    }

    /// <summary>What to do when no From address is set.</summary>
    public const string NoFromAddress =
        "Email has no From address. Set one the mail server lets this account send as, under Notifications, Delivery, Email, and save.";

    /// <summary>The address messages are sent from, or null when none is set.</summary>
    public static string? FromAddressOf(EmailConfig email)
    {
        ArgumentNullException.ThrowIfNull(email);
        return string.IsNullOrWhiteSpace(email.FromAddress) ? null : email.FromAddress.Trim();
    }

    /// <summary>Whether a message can be sent at all: email is on, with an SMTP server and a From address.</summary>
    public static bool CanSend(EmailConfig email)
    {
        ArgumentNullException.ThrowIfNull(email);
        return email.Enabled && !string.IsNullOrWhiteSpace(email.SmtpHost) && FromAddressOf(email) != null;
    }

    private static string[] AdminRecipientList(EmailConfig email) => (email.AdminRecipients ?? string.Empty)
        .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private async Task SendCoreAsync(IEnumerable<string> recipients, string subject, string body, bool isHtml, bool rethrow)
    {
        if (!_config.Email.Enabled || string.IsNullOrWhiteSpace(_config.Email.SmtpHost))
            return;

        if (FromAddressOf(_config.Email) is not { } from)
        {
            _logger.LogWarning("Email not sent: '{Subject}'. {Reason}", subject, NoFromAddress);
            if (rethrow)
                throw new InvalidOperationException(NoFromAddress);
            return;
        }

        try
        {
            var message = new MimeMessage();
            message.From.Add(new MailboxAddress(_config.Email.FromName, from));

            foreach (var recipient in recipients)
            {
                var trimmed = recipient.Trim();
                if (!string.IsNullOrWhiteSpace(trimmed))
                    message.To.Add(MailboxAddress.Parse(trimmed));
            }

            if (message.To.Count == 0) return;

            message.Subject = subject;
            message.Body = new TextPart(isHtml ? "html" : "plain") { Text = body };

            using var client = new SmtpClient();

            var tlsOption = _config.Email.UseTls
                ? SecureSocketOptions.StartTls
                : SecureSocketOptions.Auto;

            await client.ConnectAsync(_config.Email.SmtpHost, _config.Email.SmtpPort, tlsOption);
            ObserveTls(client);

            await AuthenticateAsync(client);

            await client.SendAsync(message);
            await client.DisconnectAsync(true);

            _logger.LogInformation("Email sent: '{Subject}' to {Recipients}", subject, string.Join(", ", recipients));
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to send email: '{Subject}'", subject);
            if (rethrow)
                throw;
        }
    }

    /// <summary>
    /// Records what the first connection to the mail server negotiated, or that it uses no TLS.
    /// MailKit reports the protocol and the cipher suite; the key-exchange group is not exposed.
    /// </summary>
    private void ObserveTls(SmtpClient client)
    {
        if (_tls == null || _tls.IsSettled(TlsConnectionKind.Smtp))
            return;
        if (client.IsSecure)
            _tls.Observe(TlsConnectionKind.Smtp, client.SslProtocol, client.SslCipherSuite, null);
        else
            _tls.ObserveNoTls(TlsConnectionKind.Smtp, leavesHost: !TlsObservations.IsLocalHost(_config.Email.SmtpHost));
    }

    private async Task AuthenticateAsync(SmtpClient client)
    {
        var authMethod = _config.Email.AuthMethod?.Trim();

        switch (authMethod?.ToLowerInvariant())
        {
            case "oauth2token":
                if (string.IsNullOrWhiteSpace(_config.Email.OAuth2AccessToken))
                    throw new InvalidOperationException("OAuth2Token auth requires OAuth2AccessToken to be set.");
                var tokenMechanism = new SaslMechanismOAuth2(_config.Email.Username, _config.Email.OAuth2AccessToken);
                await client.AuthenticateAsync(tokenMechanism);
                _logger.LogDebug("SMTP authenticated via OAuth2 static token for {Username}", _config.Email.Username);
                break;

            case "oauth2clientcredentials":
                var accessToken = await AcquireOAuth2TokenAsync();
                var ccMechanism = new SaslMechanismOAuth2(_config.Email.Username, accessToken);
                await client.AuthenticateAsync(ccMechanism);
                _logger.LogDebug("SMTP authenticated via OAuth2 client credentials for {Username}", _config.Email.Username);
                break;

            case "password":
            default:
                if (!string.IsNullOrWhiteSpace(_config.Email.Username))
                    await client.AuthenticateAsync(_config.Email.Username, _config.Email.Password);
                break;
        }
    }

    private async Task<string> AcquireOAuth2TokenAsync()
    {
        if (string.IsNullOrWhiteSpace(_config.Email.OAuth2TokenUrl))
            throw new InvalidOperationException("OAuth2ClientCredentials auth requires OAuth2TokenUrl to be set.");
        if (string.IsNullOrWhiteSpace(_config.Email.OAuth2ClientId))
            throw new InvalidOperationException("OAuth2ClientCredentials auth requires OAuth2ClientId to be set.");
        if (string.IsNullOrWhiteSpace(_config.Email.OAuth2ClientSecret))
            throw new InvalidOperationException("OAuth2ClientCredentials auth requires OAuth2ClientSecret to be set.");

        var scopes = !string.IsNullOrWhiteSpace(_config.Email.OAuth2Scopes)
            ? _config.Email.OAuth2Scopes
            : "https://outlook.office365.com/.default";

        var tokenRequest = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = _config.Email.OAuth2ClientId,
            ["client_secret"] = _config.Email.OAuth2ClientSecret,
            ["scope"] = scopes,
        });

        var response = await _httpClient.PostAsync(_config.Email.OAuth2TokenUrl, tokenRequest);
        if (!response.IsSuccessStatusCode)
        {
            var errorBody = await response.Content.ReadAsStringAsync();
            throw new InvalidOperationException(
                $"OAuth2 token request failed ({response.StatusCode}): {errorBody}");
        }

        var tokenResponse = await response.Content.ReadFromJsonAsync<OAuth2TokenResponse>();
        if (string.IsNullOrWhiteSpace(tokenResponse?.AccessToken))
            throw new InvalidOperationException("OAuth2 token response did not contain an access_token.");

        _logger.LogDebug("OAuth2 access token acquired from {TokenUrl}", _config.Email.OAuth2TokenUrl);
        return tokenResponse.AccessToken;
    }

    public Task SendToAdminsAsync(string subject, string body)
    {
        if (string.IsNullOrWhiteSpace(_config.Email.AdminRecipients))
            return Task.CompletedTask;

        var recipients = _config.Email.AdminRecipients
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        return SendAsync(recipients, subject, body);
    }

    private class OAuth2TokenResponse
    {
        [JsonPropertyName("access_token")]
        public string? AccessToken { get; set; }

        [JsonPropertyName("expires_in")]
        public int? ExpiresIn { get; set; }

        [JsonPropertyName("token_type")]
        public string? TokenType { get; set; }
    }
}
