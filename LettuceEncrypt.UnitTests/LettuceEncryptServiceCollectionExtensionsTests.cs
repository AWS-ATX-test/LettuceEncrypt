// Copyright (c) Nate McMaster.
// Licensed under the Apache License, Version 2.0. See License.txt in the project root for license information.

using System;
using System.Linq;
using LettuceEncrypt;
using LettuceEncrypt.Acme;
using McMaster.AspNetCore.Kestrel.Certificates;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Xunit;

namespace LettuceEncrypt.UnitTests;

public class LettuceEncryptServiceCollectionExtensionsTests
{
    // ScenarioId: SCN-8ec07386
    [Fact]
    public void AddLettuceEncrypt_HappyPath_WithConfigureCallback_ReturnsBuilderWithServices()
    {
        var services = new ServiceCollection();
        services.AddLogging();

        var builder = services.AddLettuceEncrypt(opts =>
        {
            opts.DomainNames = new[] { "example.com" };
            opts.AcceptTermsOfService = true;
            opts.EmailAddress = "admin@example.com";
        });

        Assert.NotNull(builder);
        Assert.NotNull(builder.Services);
        // Verify key services were registered
        var serviceDescriptors = builder.Services.ToList();
        Assert.True(serviceDescriptors.Any(d => d.ServiceType == typeof(IServerCertificateSelector)),
            "IServerCertificateSelector should be registered");
        Assert.True(serviceDescriptors.Any(d => d.ServiceType == typeof(ICertificateRepository)),
            "ICertificateRepository should be registered");
    }

    // ScenarioId: SCN-4b5a5b9c
    [Fact]
    public void AddLettuceEncrypt_ConfigBindTrue_BindsConfigurationToOptions()
    {
        // Arrange: provide an IConfiguration with LettuceEncrypt section
        var inMemorySettings = new System.Collections.Generic.Dictionary<string, string?>
        {
            { "LettuceEncrypt:EmailAddress", "configured@example.com" },
            { "LettuceEncrypt:AcceptTermsOfService", "true" },
            { "LettuceEncrypt:DomainNames:0", "configured.example.com" },
        };

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(inMemorySettings)
            .Build();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(config);

        var builder = services.AddLettuceEncrypt(_ => { });

        var sp = builder.Services.BuildServiceProvider();
        var options = sp.GetRequiredService<IOptionsMonitor<LettuceEncryptOptions>>().CurrentValue;

        Assert.NotNull(options);
        // The config was bound: config?.Bind was invoked because config is not null
        Assert.Equal("configured@example.com", options.EmailAddress);
        Assert.Equal("configured.example.com", options.DomainNames[0]);
    }

    // ScenarioId: SCN-eaafa60e
    [Fact]
    public void AddLettuceEncrypt_ConfigBindFalse_DoesNotBindConfiguration()
    {
        // Arrange: do NOT register IConfiguration in DI → config will be null → config?.Bind is NOT called
        var services = new ServiceCollection();
        services.AddLogging();
        // No IConfiguration registered

        var builder = services.AddLettuceEncrypt(opts =>
        {
            opts.DomainNames = new[] { "fallback.example.com" };
            opts.AcceptTermsOfService = true;
            opts.EmailAddress = "fallback@example.com";
        });

        var sp = builder.Services.BuildServiceProvider();
        var options = sp.GetRequiredService<IOptionsMonitor<LettuceEncryptOptions>>().CurrentValue;

        Assert.NotNull(options);
        // Options come from the configure callback, not from IConfiguration (which was null)
        Assert.Equal("fallback@example.com", options.EmailAddress);
        Assert.Equal("fallback.example.com", options.DomainNames[0]);
    }

    // ScenarioId: SCN-8c2a96f9
    [Fact]
    public void AddLettuceEncrypt_IServiceCollection_NoConfigureCallback_ReturnsBuilderWithRegisteredServices()
    {
        var services = new ServiceCollection();
        services.AddLogging();

        // Overload with no configure callback
        var builder = services.AddLettuceEncrypt();

        Assert.NotNull(builder);
        Assert.NotNull(builder.Services);
        Assert.Same(services, builder.Services);

        // Should have registered the same services as the overload with callback
        var descriptors = builder.Services.ToList();
        Assert.True(descriptors.Any(d => d.ServiceType == typeof(IServerCertificateSelector)),
            "IServerCertificateSelector should be registered");
        Assert.True(descriptors.Any(d => d.ServiceType == typeof(IHostedService)),
            "IHostedService registrations expected");
    }

    // ScenarioId: SCN-b5fea0b7
    [Fact]
    public void AddLettuceEncrypt_IServiceCollection_WithActionCallback_AppliesConfigureActionToOptions()
    {
        var services = new ServiceCollection();
        services.AddLogging();

        var builder = services.AddLettuceEncrypt(opts =>
        {
            opts.EmailAddress = "action@example.com";
            opts.AcceptTermsOfService = true;
            opts.DomainNames = new[] { "action.example.com" };
        });

        var sp = builder.Services.BuildServiceProvider();
        var options = sp.GetRequiredService<IOptionsMonitor<LettuceEncryptOptions>>().CurrentValue;

        Assert.NotNull(options);
        Assert.Equal("action@example.com", options.EmailAddress);
        Assert.Equal("action.example.com", options.DomainNames[0]);
    }

    [Fact]
    public void AddLettuceEncrypt_RegistersIHostedServices()
    {
        var services = new ServiceCollection();
        services.AddLogging();

        var builder = services.AddLettuceEncrypt();

        var hostedServiceDescriptors = builder.Services
            .Where(d => d.ServiceType == typeof(IHostedService))
            .ToList();

        // StartupCertificateLoader and AcmeCertificateLoader should be registered
        Assert.True(hostedServiceDescriptors.Count >= 2,
            "At least 2 IHostedService registrations expected");
    }

    [Fact]
    public void AddLettuceEncrypt_CalledTwice_DoesNotThrow()
    {
        var services = new ServiceCollection();
        services.AddLogging();

        var builder1 = services.AddLettuceEncrypt();
        var builder2 = services.AddLettuceEncrypt();

        Assert.NotNull(builder1);
        Assert.NotNull(builder2);
        Assert.Same(services, builder1.Services);
        Assert.Same(services, builder2.Services);
    }

    [Fact]
    public void AddLettuceEncrypt_RegistersICertificateAuthorityConfiguration()
    {
        var services = new ServiceCollection();
        services.AddLogging();

        var builder = services.AddLettuceEncrypt();

        var descriptors = builder.Services.ToList();
        Assert.True(
            descriptors.Any(d => d.ServiceType == typeof(ICertificateAuthorityConfiguration)),
            "ICertificateAuthorityConfiguration should be registered");
    }

    [Fact]
    public void AddLettuceEncrypt_ConfigureCallbackIsInvoked_OptionsMutated()
    {
        var services = new ServiceCollection();
        services.AddLogging();

        bool callbackInvoked = false;
        var builder = services.AddLettuceEncrypt(opts =>
        {
            callbackInvoked = true;
            opts.AcceptTermsOfService = true;
            opts.DomainNames = new[] { "mutated.example.com" };
            opts.EmailAddress = "mutated@example.com";
        });

        var sp = builder.Services.BuildServiceProvider();
        // Resolving the options triggers the configuration
        var options = sp.GetRequiredService<IOptionsMonitor<LettuceEncryptOptions>>().CurrentValue;

        Assert.True(callbackInvoked);
        Assert.Equal("mutated.example.com", options.DomainNames[0]);
        Assert.Equal("mutated@example.com", options.EmailAddress);
    }
}
