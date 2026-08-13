// Copyright (c) Nate McMaster.
// Licensed under the Apache License, Version 2.0. See License.txt in the project root for license information.

using System;
using System.Linq;
using LettuceEncrypt;
using LettuceEncrypt.Acme;
using McMaster.AspNetCore.Kestrel.Certificates;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Xunit;

namespace LettuceEncrypt.UnitTests;

public class LettuceEncryptServiceCollectionExtensionsTests
{
    // ScenarioId: SCN-8c2a96f9
    [Fact]
    public void AddLettuceEncrypt_IServiceCollection_HappyPath_ReturnsBuilderAndRegistersServices()
    {
        var services = new ServiceCollection();

        var builder = services.AddLettuceEncrypt();

        Assert.NotNull(builder);
        Assert.Same(services, builder.Services);

        // Verify key services are registered
        Assert.Contains(services, sd => sd.ServiceType == typeof(IServerCertificateSelector));
        Assert.Contains(services, sd => sd.ServiceType == typeof(IHostedService));
    }

    // ScenarioId: SCN-b5fea0b7
    [Fact]
    public void AddLettuceEncrypt_WithConfigureAction_AppliesConfigurationAndRegistersServices()
    {
        var services = new ServiceCollection();
        bool configureWasCalled = false;

        var builder = services.AddLettuceEncrypt(opts =>
        {
            configureWasCalled = true;
            opts.EmailAddress = "test@example.com";
            opts.DomainNames = new[] { "example.com" };
            opts.AcceptTermsOfService = true;
        });

        Assert.NotNull(builder);
        Assert.Same(services, builder.Services);
        Assert.Contains(services, sd => sd.ServiceType == typeof(IServerCertificateSelector));
        Assert.Contains(services, sd => sd.ServiceType == typeof(IHostedService));

        // Build the provider to trigger the configure callback
        var sp = services.BuildServiceProvider();
        var options = sp.GetRequiredService<IOptions<LettuceEncryptOptions>>().Value;

        Assert.True(configureWasCalled);
        Assert.Equal("test@example.com", options.EmailAddress);
        Assert.Single(options.DomainNames);
        Assert.Equal("example.com", options.DomainNames[0]);
    }

    // ScenarioId: SCN-8ec07386
    [Fact]
    public void AddLettuceEncrypt_RegistersCertificateAuthorityConfiguration()
    {
        var services = new ServiceCollection();

        var builder = services.AddLettuceEncrypt();

        Assert.NotNull(builder);
        Assert.Contains(services, sd => sd.ServiceType == typeof(ICertificateAuthorityConfiguration));
    }

    [Fact]
    public void AddLettuceEncrypt_RegistersIServerCertificateSelector()
    {
        var services = new ServiceCollection();

        services.AddLettuceEncrypt();

        Assert.Contains(services, sd => sd.ServiceType == typeof(IServerCertificateSelector));
    }

    [Fact]
    public void AddLettuceEncrypt_RegistersMultipleIHostedServices()
    {
        var services = new ServiceCollection();

        services.AddLettuceEncrypt();

        var hostedServiceCount = services.Count(sd => sd.ServiceType == typeof(IHostedService));
        Assert.True(hostedServiceCount >= 2, $"Expected at least 2 IHostedService registrations, but found {hostedServiceCount}");
    }

    [Fact]
    public void AddLettuceEncrypt_NoConfigureOverload_SameAsEmptyConfigureAction()
    {
        var services1 = new ServiceCollection();
        var services2 = new ServiceCollection();

        services1.AddLettuceEncrypt();
        services2.AddLettuceEncrypt(_ => { });

        // Both should register the same service types
        var types1 = services1.Select(sd => sd.ServiceType).OrderBy(t => t.FullName).ToList();
        var types2 = services2.Select(sd => sd.ServiceType).OrderBy(t => t.FullName).ToList();

        Assert.Equal(types1.Count, types2.Count);
    }

    [Fact]
    public void AddLettuceEncrypt_ReturnsBuilderWithSameServiceCollection()
    {
        var services = new ServiceCollection();

        var builder = services.AddLettuceEncrypt();

        Assert.NotNull(builder);
        Assert.NotNull(builder.Services);
        Assert.Same(services, builder.Services);
    }

    [Fact]
    public void AddLettuceEncrypt_ConfigureAction_OptionsAreApplied()
    {
        var services = new ServiceCollection();
        services.AddLettuceEncrypt(opts =>
        {
            opts.UseStagingServer = true;
            opts.AcceptTermsOfService = true;
        });

        var sp = services.BuildServiceProvider();
        var options = sp.GetRequiredService<IOptions<LettuceEncryptOptions>>().Value;

        Assert.True(options.UseStagingServer);
        Assert.True(options.AcceptTermsOfService);
    }
}
