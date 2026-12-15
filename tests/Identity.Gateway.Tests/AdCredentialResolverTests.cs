using Identity.Infrastructure.Endpoints;
using Microsoft.Extensions.Configuration;

namespace Identity.Gateway.Tests;

public sealed class AdCredentialResolverTests
{
    private static ConfigurationAdCredentialResolver Resolver(params (string Key, string Value)[] entries) =>
        new(new ConfigurationBuilder()
            .AddInMemoryCollection(entries.Select(e => new KeyValuePair<string, string?>(e.Key, e.Value)))
            .Build());

    [Fact]
    public void Resolve_reads_the_password_for_the_reference()
    {
        var resolver = Resolver(($"{ConfigurationAdCredentialResolver.SectionPath}:ad-prod", "s3cret"));

        var result = resolver.Resolve("ad-prod");

        Assert.True(result.IsSuccess);
        Assert.Equal("s3cret", result.Value);
    }

    [Fact]
    public void Resolve_fails_when_the_reference_is_missing()
    {
        var resolver = Resolver();

        var result = resolver.Resolve(null);

        Assert.False(result.IsSuccess);
        Assert.Equal("ad.bind_password_ref_missing", result.Error!.Code);
    }

    [Fact]
    public void Resolve_fails_when_no_secret_exists_and_does_not_echo_the_reference_value()
    {
        var resolver = Resolver(($"{ConfigurationAdCredentialResolver.SectionPath}:other", "s3cret"));

        var result = resolver.Resolve("ad-prod");

        Assert.False(result.IsSuccess);
        Assert.Equal("ad.bind_password_missing", result.Error!.Code);
        Assert.DoesNotContain("s3cret", result.Error.Message);
    }
}
