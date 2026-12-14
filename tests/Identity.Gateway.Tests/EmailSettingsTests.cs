using Identity.Application.Settings;
using Identity.Contracts;

namespace Identity.Gateway.Tests;

public sealed class EmailSettingsValidatorTests
{
    private static readonly EmailSettingsValidator Validator = new();

    private static EmailSettingsDto Settings(
        bool enabled = true,
        string? host = "smtp.example.com",
        int port = 587,
        string? from = "no-reply@example.com",
        string? fromDisplayName = "شرکت الف",
        string? username = "mailer",
        string? password = null,
        string security = "starttls") => new(enabled, host, port, from, fromDisplayName, username, password, security);

    [Fact]
    public void A_complete_mail_server_is_valid()
    {
        Assert.True(Validator.Validate(Settings()).IsValid);
    }

    [Fact]
    public void A_disabled_mail_server_needs_no_values()
    {
        Assert.True(Validator.Validate(Settings(enabled: false, host: null, from: null)).IsValid);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    public void An_enabled_mail_server_needs_a_host(string? host)
    {
        Assert.False(Validator.Validate(Settings(host: host)).IsValid);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("no-reply")]
    public void An_enabled_mail_server_needs_a_sender_address(string? from)
    {
        Assert.False(Validator.Validate(Settings(from: from)).IsValid);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(65536)]
    public void The_port_is_between_1_and_65535(int port)
    {
        Assert.False(Validator.Validate(Settings(port: port)).IsValid);
    }

    [Theory]
    [InlineData("starttls")]
    [InlineData("ssl")]
    [InlineData("none")]
    public void The_three_encryption_modes_are_valid(string security)
    {
        Assert.True(Validator.Validate(Settings(security: security)).IsValid);
    }

    [Fact]
    public void An_unknown_encryption_mode_is_refused()
    {
        Assert.False(Validator.Validate(Settings(security: "rot13")).IsValid);
    }

    [Fact]
    public void A_long_sender_name_is_refused()
    {
        Assert.False(Validator.Validate(Settings(fromDisplayName: new string('ا', 101))).IsValid);
    }
}
