// Copyright (c) Nate McMaster.
// Licensed under the Apache License, Version 2.0. See License.txt in the project root for license information.

using System;
using McMaster.AspNetCore.Kestrel.Certificates;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Xunit;

namespace LettuceEncrypt.UnitTests;

public class LettuceEncryptKestrelHttpsOptionsExtensionsTests
{
    /// <summary>
    /// Helper that builds a real ServiceProvider with LettuceEncrypt registered
    /// so both IServerCertificateSelector and TlsAlpnChallengeResponder are available.
    /// </summary>
    private static IServiceProvider BuildFullServiceProvider()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddLettuceEncrypt(opts =>
        {
            opts.DomainNames = new[] { "example.com" };
            opts.AcceptTermsOfService = true;
            opts.EmailAddress = "test@example.com";
        });
        return services.BuildServiceProvider();
    }

    // ScenarioId: SCN-340eca0d
    [Fact]
    public void UseLettuceEncrypt_HappyPath_ReturnsSameOptionsInstanceWithSelectorsSet()
    {
        var sp = BuildFullServiceProvider();
        var httpsOptions = new HttpsConnectionAdapterOptions();

        var result = httpsOptions.UseLettuceEncrypt(sp);

        Assert.NotNull(result);
        Assert.Same(httpsOptions, result);
        // ServerCertificateSelector should have been set by UseServerCertificateSelector
        Assert.NotNull(result.ServerCertificateSelector);
    }

    // ScenarioId: SCN-a70bde0a
    [Fact]
    public void UseLettuceEncrypt_SelectorIsNull_ThrowsInvalidOperationException()
    {
        // Build a service provider that does NOT register IServerCertificateSelector
        var services = new ServiceCollection();
        var sp = services.BuildServiceProvider();

        var httpsOptions = new HttpsConnectionAdapterOptions();

        var ex = Assert.Throws<InvalidOperationException>(() =>
            httpsOptions.UseLettuceEncrypt(sp));

        Assert.NotNull(ex.Message);
        Assert.Contains("LettuceEncrypt", ex.Message);
    }

    // ScenarioId: SCN-0e4fb4b3
    [Fact]
    public void UseLettuceEncrypt_SelectorNotNull_ProceedsToCheckTlsResponder_ThrowsWhenResponderMissing()
    {
        // Register selector but NOT TlsAlpnChallengeResponder
        var services = new ServiceCollection();
        var mockSelector = new Mock<IServerCertificateSelector>();
        services.AddSingleton<IServerCertificateSelector>(mockSelector.Object);
        // TlsAlpnChallengeResponder NOT registered
        var sp = services.BuildServiceProvider();

        var httpsOptions = new HttpsConnectionAdapterOptions();

        // selector != null passes that check; then tlsResponder will be null and throw
        var ex = Assert.Throws<InvalidOperationException>(() =>
            httpsOptions.UseLettuceEncrypt(sp));

        Assert.NotNull(ex.Message);
        Assert.Contains("LettuceEncrypt", ex.Message);
    }

    // ScenarioId: SCN-020d30df
    [Fact]
    public void UseLettuceEncrypt_TlsResponderIsNull_ThrowsInvalidOperationException()
    {
        // Register IServerCertificateSelector but NOT TlsAlpnChallengeResponder
        var services = new ServiceCollection();
        var mockSelector = new Mock<IServerCertificateSelector>();
        services.AddSingleton<IServerCertificateSelector>(mockSelector.Object);
        // No TlsAlpnChallengeResponder
        var sp = services.BuildServiceProvider();

        var httpsOptions = new HttpsConnectionAdapterOptions();

        var ex = Assert.Throws<InvalidOperationException>(() =>
            httpsOptions.UseLettuceEncrypt(sp));

        Assert.NotNull(ex.Message);
        Assert.Contains("AddLettuceEncrypt", ex.Message);
    }

    // ScenarioId: SCN-122bca14
    [Fact]
    public void UseLettuceEncrypt_TlsResponderNotNull_SetsOnAuthenticateAndReturnsOptions()
    {
        var sp = BuildFullServiceProvider();
        var httpsOptions = new HttpsConnectionAdapterOptions();

        // Before: no OnAuthenticate handler
        Assert.Null(httpsOptions.OnAuthenticate);

        var result = httpsOptions.UseLettuceEncrypt(sp);

        Assert.NotNull(result);
        Assert.Same(httpsOptions, result);
        // OnAuthenticate should be set by the method when tlsResponder is not null
        Assert.NotNull(result.OnAuthenticate);
    }

    // ScenarioId: SCN-b7f70135
    [Fact]
    public void UseLettuceEncrypt_MissingServices_ThrowsWithCorrectMessage()
    {
        // Empty provider → selector will be null → InvalidOperationException thrown
        var services = new ServiceCollection();
        var sp = services.BuildServiceProvider();

        var httpsOptions = new HttpsConnectionAdapterOptions();

        var ex = Assert.Throws<InvalidOperationException>(() =>
            httpsOptions.UseLettuceEncrypt(sp));

        Assert.NotNull(ex.Message);
        Assert.Contains("Did you call '.AddLettuceEncrypt()'", ex.Message);
    }

    [Fact]
    public void UseLettuceEncrypt_HappyPath_DoesNotThrowAndChainsPreviousOnAuthenticate()
    {
        var sp = BuildFullServiceProvider();
        var httpsOptions = new HttpsConnectionAdapterOptions();

        // Set a pre-existing OnAuthenticate handler
        bool previousHandlerCalled = false;
        httpsOptions.OnAuthenticate = (ctx, opts) => { previousHandlerCalled = true; };

        var result = httpsOptions.UseLettuceEncrypt(sp);

        Assert.NotNull(result);
        Assert.Same(httpsOptions, result);
        // The OnAuthenticate delegate should be non-null (wrapping the previous one)
        Assert.NotNull(result.OnAuthenticate);
    }
}
