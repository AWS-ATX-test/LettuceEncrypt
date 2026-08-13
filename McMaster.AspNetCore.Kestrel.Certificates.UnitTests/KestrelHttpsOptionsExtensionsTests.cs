// Copyright (c) Nate McMaster.
// Licensed under the Apache License, Version 2.0. See License.txt in the project root for license information.

using System.Security.Cryptography.X509Certificates;
using McMaster.AspNetCore.Kestrel.Certificates;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Moq;
using Xunit;

namespace McMaster.AspNetCore.Kestrel.Certificates.UnitTests;

public class KestrelHttpsOptionsExtensionsTests
{
    // -----------------------------------------------------------------------
    // Helper: create a self-signed test certificate
    // -----------------------------------------------------------------------
    private static X509Certificate2 CreateSelfSignedCert()
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var req = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            "CN=TestCert", rsa,
            System.Security.Cryptography.HashAlgorithmName.SHA256,
            System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365));
    }

    // -----------------------------------------------------------------------
    // SCN-8c37a02f  happy path
    // -----------------------------------------------------------------------

    // ScenarioId: SCN-8c37a02f
    [Fact]
    public void UseServerCertificateSelector_HappyPath_ReturnsSameOptionsInstance()
    {
        // Arrange
        var httpsOptions = new HttpsConnectionAdapterOptions();
        var cert = CreateSelfSignedCert();

        var selectorMock = new Mock<IServerCertificateSelector>();
        selectorMock
            .Setup(s => s.Select(It.IsAny<ConnectionContext>(), It.IsAny<string?>()))
            .Returns(cert);

        // Act
        var returned = httpsOptions.UseServerCertificateSelector(selectorMock.Object);

        // Assert — the same instance is returned (fluent API contract)
        Assert.NotNull(returned);
        Assert.Same(httpsOptions, returned);

        // Assert — the ServerCertificateSelector delegate was installed
        Assert.NotNull(returned.ServerCertificateSelector);
    }

    // -----------------------------------------------------------------------
    // SCN-e573e366  branch TRUE: primaryCert is non-null so ?? short-circuits
    // -----------------------------------------------------------------------

    // ScenarioId: SCN-e573e366
    [Fact]
    public void UseServerCertificateSelector_PrimaryCertNonNull_ReturnsPrimaryAndIgnoresFallback()
    {
        // Arrange
        var primaryCert = CreateSelfSignedCert();
        var fallbackCert = CreateSelfSignedCert();

        // Install a pre-existing fallback selector on the options
        var httpsOptions = new HttpsConnectionAdapterOptions();
        httpsOptions.ServerCertificateSelector = (_, _) => fallbackCert;

        var selectorMock = new Mock<IServerCertificateSelector>();
        selectorMock
            .Setup(s => s.Select(It.IsAny<ConnectionContext>(), It.IsAny<string?>()))
            .Returns(primaryCert);

        // Act
        var returned = httpsOptions.UseServerCertificateSelector(selectorMock.Object);

        // Invoke the installed delegate (connectionContext may be null in Kestrel internals;
        // cast explicitly to satisfy the nullable ConnectionContext parameter)
        var selected = returned.ServerCertificateSelector!(null, "example.com");

        // Assert — primary certificate wins, fallback was NOT used
        Assert.NotNull(selected);
        Assert.Same(primaryCert, selected);
        Assert.NotSame(fallbackCert, selected);
    }

    // -----------------------------------------------------------------------
    // SCN-8ee6ac2a  branch FALSE: primaryCert is null so ?? falls through to fallback
    // -----------------------------------------------------------------------

    // ScenarioId: SCN-8ee6ac2a
    [Fact]
    public void UseServerCertificateSelector_PrimaryCertNull_ReturnsFallbackSelectorResult()
    {
        // Arrange
        var fallbackCert = CreateSelfSignedCert();

        // Install a pre-existing fallback selector on the options
        var httpsOptions = new HttpsConnectionAdapterOptions();
        httpsOptions.ServerCertificateSelector = (_, _) => fallbackCert;

        // Primary selector returns null — forces the ?? branch to be FALSE (i.e. falls
        // through to the fallback selector)
        var selectorMock = new Mock<IServerCertificateSelector>();
        selectorMock
            .Setup(s => s.Select(It.IsAny<ConnectionContext>(), It.IsAny<string?>()))
            .Returns((X509Certificate2?)null);

        // Act
        var returned = httpsOptions.UseServerCertificateSelector(selectorMock.Object);
        var selected = returned.ServerCertificateSelector!(null, "example.com");

        // Assert — fallback certificate is used because primary returned null
        Assert.NotNull(selected);
        Assert.Same(fallbackCert, selected);
    }

    // -----------------------------------------------------------------------
    // Extra: no fallback selector and primary returns null → overall result is null
    // -----------------------------------------------------------------------
    [Fact]
    public void UseServerCertificateSelector_PrimaryCertNullAndNoFallback_ReturnsNull()
    {
        // Arrange
        var httpsOptions = new HttpsConnectionAdapterOptions();
        // No pre-existing ServerCertificateSelector; default is null

        var selectorMock = new Mock<IServerCertificateSelector>();
        selectorMock
            .Setup(s => s.Select(It.IsAny<ConnectionContext>(), It.IsAny<string?>()))
            .Returns((X509Certificate2?)null);

        // Act
        var returned = httpsOptions.UseServerCertificateSelector(selectorMock.Object);
        var selected = returned.ServerCertificateSelector!(null, "example.com");

        // Assert — both primary and fallback are null, so result should be null
        Assert.Null(selected);
        // Verify the selector was actually invoked
        selectorMock.Verify(s => s.Select(It.IsAny<ConnectionContext>(), It.Is<string?>(d => d == "example.com")), Times.Once);
    }

    // -----------------------------------------------------------------------
    // Extra: domain name is passed through to the injected selector
    // -----------------------------------------------------------------------
    [Fact]
    public void UseServerCertificateSelector_PassesDomainNameToSelector()
    {
        // Arrange
        var cert = CreateSelfSignedCert();
        string? capturedDomain = null;

        var httpsOptions = new HttpsConnectionAdapterOptions();

        var selectorMock = new Mock<IServerCertificateSelector>();
        selectorMock
            .Setup(s => s.Select(It.IsAny<ConnectionContext>(), It.IsAny<string?>()))
            .Callback<ConnectionContext, string?>((_, domain) => capturedDomain = domain)
            .Returns(cert);

        // Act
        var returned = httpsOptions.UseServerCertificateSelector(selectorMock.Object);
        returned.ServerCertificateSelector!(null, "my.domain.test");

        // Assert
        Assert.Equal("my.domain.test", capturedDomain);
        Assert.NotNull(returned.ServerCertificateSelector);
    }

    // -----------------------------------------------------------------------
    // Extra: null domain name is handled (SNI not available path)
    // -----------------------------------------------------------------------
    [Fact]
    public void UseServerCertificateSelector_NullDomainName_SelectorStillInvoked()
    {
        // Arrange
        var cert = CreateSelfSignedCert();
        var httpsOptions = new HttpsConnectionAdapterOptions();

        var selectorMock = new Mock<IServerCertificateSelector>();
        selectorMock
            .Setup(s => s.Select(It.IsAny<ConnectionContext>(), It.IsAny<string?>()))
            .Returns(cert);

        // Act
        var returned = httpsOptions.UseServerCertificateSelector(selectorMock.Object);
        var selected = returned.ServerCertificateSelector!(null, null);

        // Assert
        Assert.NotNull(selected);
        Assert.Same(cert, selected);
        selectorMock.Verify(s => s.Select(It.IsAny<ConnectionContext>(), It.Is<string?>(d => d == null)), Times.Once);
    }
}
