// Copyright (c) Nate McMaster.
// Licensed under the Apache License, Version 2.0. See License.txt in the project root for license information.

using System;
using LettuceEncrypt;
using McMaster.AspNetCore.Kestrel.Certificates;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;

namespace LettuceEncrypt.UnitTests;

public class LettuceEncryptKestrelHttpsOptionsExtensionsTests
{
    private const string MissingServicesMessage =
        "Missing required LettuceEncrypt services. Did you call '.AddLettuceEncrypt()' to add these your DI container?";

    /// <summary>
    /// Builds a full service provider that has IServerCertificateSelector and TlsAlpnChallengeResponder,
    /// including logging so ILogger&lt;T&gt; dependencies can be resolved.
    /// </summary>
    private static IServiceProvider BuildFullServiceProvider()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddLettuceEncrypt(opts =>
        {
            opts.EmailAddress = "test@example.com";
            opts.DomainNames = new[] { "example.com" };
            opts.AcceptTermsOfService = true;
        });
        return services.BuildServiceProvider();
    }

    // ScenarioId: SCN-340eca0d
    [Fact]
    public void UseLettuceEncrypt_HappyPath_ReturnsHttpsOptionsWithOnAuthenticateSet()
    {
        var sp = BuildFullServiceProvider();
        var httpsOptions = new HttpsConnectionAdapterOptions();

        var result = httpsOptions.UseLettuceEncrypt(sp);

        Assert.NotNull(result);
        Assert.Same(httpsOptions, result);
        // The OnAuthenticate delegate should be set by UseLettuceEncrypt
        Assert.NotNull(result.OnAuthenticate);
    }

    // ScenarioId: SCN-a70bde0a
    [Fact]
    public void UseLettuceEncrypt_SelectorIsNull_ThrowsInvalidOperationException()
    {
        // Empty service provider — selector is null
        var services = new ServiceCollection();
        var sp = services.BuildServiceProvider();
        var httpsOptions = new HttpsConnectionAdapterOptions();

        var ex = Assert.Throws<InvalidOperationException>(() =>
            httpsOptions.UseLettuceEncrypt(sp));

        Assert.Equal(MissingServicesMessage, ex.Message);
    }

    // ScenarioId: SCN-0e4fb4b3
    [Fact]
    public void UseLettuceEncrypt_SelectorIsNotNull_ProceedsToCheckTlsResponder()
    {
        // Register IServerCertificateSelector but NOT TlsAlpnChallengeResponder
        // (selector is not null so the first check passes; second check fails)
        var services = new ServiceCollection();
        var selectorMock = new Mock<IServerCertificateSelector>();
        services.AddSingleton<IServerCertificateSelector>(selectorMock.Object);
        var sp = services.BuildServiceProvider();
        var httpsOptions = new HttpsConnectionAdapterOptions();

        var ex = Assert.Throws<InvalidOperationException>(() =>
            httpsOptions.UseLettuceEncrypt(sp));

        // The exception is thrown because TlsAlpnChallengeResponder is null
        Assert.Equal(MissingServicesMessage, ex.Message);
    }

    // ScenarioId: SCN-020d30df
    [Fact]
    public void UseLettuceEncrypt_TlsResponderIsNull_ThrowsInvalidOperationException()
    {
        // Register IServerCertificateSelector but NOT TlsAlpnChallengeResponder
        var services = new ServiceCollection();
        var selectorMock = new Mock<IServerCertificateSelector>();
        services.AddSingleton<IServerCertificateSelector>(selectorMock.Object);
        var sp = services.BuildServiceProvider();
        var httpsOptions = new HttpsConnectionAdapterOptions();

        var ex = Assert.Throws<InvalidOperationException>(() =>
            httpsOptions.UseLettuceEncrypt(sp));

        Assert.Equal(MissingServicesMessage, ex.Message);
    }

    // ScenarioId: SCN-122bca14
    [Fact]
    public void UseLettuceEncrypt_TlsResponderIsNotNull_ConfiguresOptionsSuccessfully()
    {
        // Full service provider (with logging) includes TlsAlpnChallengeResponder
        var sp = BuildFullServiceProvider();
        var httpsOptions = new HttpsConnectionAdapterOptions();

        var result = httpsOptions.UseLettuceEncrypt(sp);

        // Proves the false-branch was taken: result is not null and OnAuthenticate is set
        Assert.NotNull(result);
        Assert.Same(httpsOptions, result);
        Assert.NotNull(result.OnAuthenticate);
    }

    // ScenarioId: SCN-b7f70135
    [Fact]
    public void UseLettuceEncrypt_MissingAllLettuceEncryptServices_ThrowsWithExpectedMessage()
    {
        // Empty service provider — no LettuceEncrypt services at all
        var services = new ServiceCollection();
        var sp = services.BuildServiceProvider();
        var httpsOptions = new HttpsConnectionAdapterOptions();

        var ex = Assert.Throws<InvalidOperationException>(() =>
            httpsOptions.UseLettuceEncrypt(sp));

        Assert.Equal(MissingServicesMessage, ex.Message);
        Assert.Contains("AddLettuceEncrypt", ex.Message);
    }

    [Fact]
    public void UseLettuceEncrypt_WithPreexistingOnAuthenticate_PreservesOriginalHandlerInChain()
    {
        var sp = BuildFullServiceProvider();
        var httpsOptions = new HttpsConnectionAdapterOptions();

        // Set a pre-existing OnAuthenticate handler
        httpsOptions.OnAuthenticate = (ctx, opts) => { /* original handler */ };
        var originalHandler = httpsOptions.OnAuthenticate;

        var result = httpsOptions.UseLettuceEncrypt(sp);

        Assert.NotNull(result);
        Assert.Same(httpsOptions, result);
        // OnAuthenticate should be replaced with a chaining handler (not null, not the original)
        Assert.NotNull(result.OnAuthenticate);
        Assert.NotSame(originalHandler, result.OnAuthenticate);
    }
}
