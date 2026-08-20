// Tests for KestrelHttpsOptionsExtensions
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using McMaster.AspNetCore.Kestrel.Certificates;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Moq;
using Xunit;

namespace McMaster.AspNetCore.Kestrel.Certificates.UnitTests;

public class KestrelHttpsOptionsExtensionsTests
{
    /// <summary>
    /// Creates a minimal self-signed certificate for use in tests.
    /// </summary>
    private static X509Certificate2 CreateSelfSignedCert()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest(
            "CN=test",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        return req.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(365));
    }

    // ScenarioId: SCN-8c37a02f
    [Fact]
    public void UseServerCertificateSelector_HappyPath_ReturnsSameOptionsInstanceWithDelegateSet()
    {
        // Arrange
        var httpsOptions = new HttpsConnectionAdapterOptions();
        var cert = CreateSelfSignedCert();

        var mockSelector = new Mock<IServerCertificateSelector>();
        mockSelector
            .Setup(s => s.Select(It.IsAny<Microsoft.AspNetCore.Connections.ConnectionContext>(), It.IsAny<string?>()))
            .Returns(cert);

        // Act
        var result = httpsOptions.UseServerCertificateSelector(mockSelector.Object);

        // Assert 1 – returns the same options instance (fluent API contract)
        Assert.Same(httpsOptions, result);

        // Assert 2 – a ServerCertificateSelector delegate has been installed
        Assert.NotNull(result.ServerCertificateSelector);

        // Assert 3 – invoking the delegate returns the certificate from our selector
        var returnedCert = result.ServerCertificateSelector!(null, "example.com");
        Assert.NotNull(returnedCert);
        Assert.Equal(cert.Thumbprint, returnedCert.Thumbprint);
    }

    // ScenarioId: SCN-e573e366
    [Fact]
    public void UseServerCertificateSelector_PrimaryCertFound_ReturnsPrimaryAndDoesNotInvokeFallback()
    {
        // Arrange – primaryCert is non-null → the `??` short-circuits, fallback is never called
        var httpsOptions = new HttpsConnectionAdapterOptions();
        var primaryCert = CreateSelfSignedCert();

        var fallbackInvoked = false;
        httpsOptions.ServerCertificateSelector = (_, _) =>
        {
            fallbackInvoked = true;
            return CreateSelfSignedCert(); // a different cert – must NOT be returned
        };

        var mockSelector = new Mock<IServerCertificateSelector>();
        mockSelector
            .Setup(s => s.Select(It.IsAny<Microsoft.AspNetCore.Connections.ConnectionContext>(), It.IsAny<string?>()))
            .Returns(primaryCert);

        // Act
        var result = httpsOptions.UseServerCertificateSelector(mockSelector.Object);
        var returnedCert = result.ServerCertificateSelector!(null, "example.com");

        // Assert 1 – the primary cert is returned
        Assert.NotNull(returnedCert);
        Assert.Equal(primaryCert.Thumbprint, returnedCert.Thumbprint);

        // Assert 2 – the fallback selector was NOT invoked (true-branch: primary wins)
        Assert.False(fallbackInvoked, "Fallback selector must not be called when primary cert is non-null.");
    }

    // ScenarioId: SCN-8ee6ac2a
    [Fact]
    public void UseServerCertificateSelector_PrimaryCertNull_InvokesFallbackAndReturnsFallbackCert()
    {
        // Arrange – primary selector returns null → the `??` falls through to fallbackSelector?.Invoke(...)
        var httpsOptions = new HttpsConnectionAdapterOptions();
        var fallbackCert = CreateSelfSignedCert();

        var fallbackInvoked = false;
        httpsOptions.ServerCertificateSelector = (_, _) =>
        {
            fallbackInvoked = true;
            return fallbackCert;
        };

        var mockSelector = new Mock<IServerCertificateSelector>();
        mockSelector
            .Setup(s => s.Select(It.IsAny<Microsoft.AspNetCore.Connections.ConnectionContext>(), It.IsAny<string?>()))
            .Returns((X509Certificate2?)null);

        // Act
        var result = httpsOptions.UseServerCertificateSelector(mockSelector.Object);
        var returnedCert = result.ServerCertificateSelector!(null, "example.com");

        // Assert 1 – the fallback cert is returned (false-branch: primary was null)
        Assert.NotNull(returnedCert);
        Assert.Equal(fallbackCert.Thumbprint, returnedCert.Thumbprint);

        // Assert 2 – fallback was actually invoked
        Assert.True(fallbackInvoked, "Fallback selector must be called when primary cert is null.");
    }

    [Fact]
    public void UseServerCertificateSelector_NoFallbackAndPrimaryReturnsNull_ReturnsNull()
    {
        // Arrange – no prior ServerCertificateSelector and primary returns null → result is null
        var httpsOptions = new HttpsConnectionAdapterOptions();
        // Do NOT assign httpsOptions.ServerCertificateSelector (leave it null)

        var mockSelector = new Mock<IServerCertificateSelector>();
        mockSelector
            .Setup(s => s.Select(It.IsAny<Microsoft.AspNetCore.Connections.ConnectionContext>(), It.IsAny<string?>()))
            .Returns((X509Certificate2?)null);

        // Act
        var result = httpsOptions.UseServerCertificateSelector(mockSelector.Object);
        var returnedCert = result.ServerCertificateSelector!(null, "example.com");

        // Assert 1 – null is returned when both primary and fallback are absent
        Assert.Null(returnedCert);

        // Assert 2 – the options instance is still the same (fluent return contract)
        Assert.Same(httpsOptions, result);
    }

    [Fact]
    public void UseServerCertificateSelector_DomainNameForwardedToInnerSelector()
    {
        // Arrange – verify the domainName string is passed through to the inner selector unchanged
        var httpsOptions = new HttpsConnectionAdapterOptions();
        var cert = CreateSelfSignedCert();
        const string expectedDomain = "subdomain.example.com";
        string? capturedDomain = null;

        var mockSelector = new Mock<IServerCertificateSelector>();
        mockSelector
            .Setup(s => s.Select(
                It.IsAny<Microsoft.AspNetCore.Connections.ConnectionContext>(),
                It.IsAny<string?>()))
            .Callback((Microsoft.AspNetCore.Connections.ConnectionContext ctx, string? domain) =>
            {
                capturedDomain = domain;
            })
            .Returns(cert);

        // Act
        var result = httpsOptions.UseServerCertificateSelector(mockSelector.Object);
        result.ServerCertificateSelector!(null, expectedDomain);

        // Assert 1 – the domain was captured (callback fired)
        Assert.NotNull(capturedDomain);

        // Assert 2 – the exact domain string was forwarded
        Assert.Equal(expectedDomain, capturedDomain);
    }
}
