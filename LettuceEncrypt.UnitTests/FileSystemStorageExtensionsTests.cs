// Copyright (c) Nate McMaster.
// Licensed under the Apache License, Version 2.0. See License.txt in the project root for license information.

using System;
using System.IO;
using System.Linq;
using LettuceEncrypt;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Xunit;

namespace LettuceEncrypt.UnitTests;

public class FileSystemStorageExtensionsTests
{
    private static (ILettuceEncryptServiceBuilder builder, IServiceCollection services) CreateBuilder()
    {
        var services = new ServiceCollection();
        var mock = new Mock<ILettuceEncryptServiceBuilder>();
        mock.Setup(b => b.Services).Returns(services);
        return (mock.Object, services);
    }

    // ScenarioId: SCN-4d7f7a5b
    [Fact]
    public void PersistDataToDirectory_HappyPath_RegistersServicesAndReturnsBuilder()
    {
        var (builder, services) = CreateBuilder();
        var directory = new DirectoryInfo(Path.GetTempPath());

        var result = builder.PersistDataToDirectory(directory, "testpassword");

        Assert.Same(builder, result);
        // Verify that ICertificateRepository was registered
        Assert.Contains(services, sd => sd.ServiceType == typeof(ICertificateRepository));
        // Verify that ICertificateSource was also registered
        Assert.Contains(services, sd => sd.ServiceType == typeof(ICertificateSource));
    }

    // ScenarioId: SCN-8e3b009c
    [Fact]
    public void PersistDataToDirectory_IfOtherRepoRootDirEqualsDirectory_True_ReturnsBuilderEarly()
    {
        // First call populates an existing FileSystemCertificateRepository via the method itself
        var (builder, services) = CreateBuilder();
        var directory = new DirectoryInfo(Path.GetTempPath());
        const string password = "samepassword";

        // First call — registers a FileSystemCertificateRepository for the directory
        builder.PersistDataToDirectory(directory, password);
        var countAfterFirst = services.Count(sd => sd.ServiceType == typeof(ICertificateRepository));

        // Second call with same directory and same password — should return early
        var result = builder.PersistDataToDirectory(directory, password);
        var countAfterSecond = services.Count(sd => sd.ServiceType == typeof(ICertificateRepository));

        Assert.Same(builder, result);
        // True-branch: no additional ICertificateRepository was added
        Assert.Equal(countAfterFirst, countAfterSecond);
    }

    // ScenarioId: SCN-78124993
    [Fact]
    public void PersistDataToDirectory_IfOtherRepoRootDirEqualsDirectory_False_AddsNewRepository()
    {
        // Register a repo for directory1, then call with directory2 — condition is false
        var (builder, services) = CreateBuilder();
        var dir1 = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "le_test_dir1_" + Guid.NewGuid().ToString("N")));
        var dir2 = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "le_test_dir2_" + Guid.NewGuid().ToString("N")));
        const string password = "password";

        // First call for dir1
        builder.PersistDataToDirectory(dir1, password);
        var countAfterFirst = services.Count(sd => sd.ServiceType == typeof(ICertificateRepository));

        // Second call for dir2 — different directory, should add another repository
        var result = builder.PersistDataToDirectory(dir2, password);
        var countAfterSecond = services.Count(sd => sd.ServiceType == typeof(ICertificateRepository));

        Assert.Same(builder, result);
        // False-branch: a new ICertificateRepository was added
        Assert.True(countAfterSecond > countAfterFirst);
    }

    // ScenarioId: SCN-1639b4b9
    [Fact]
    public void PersistDataToDirectory_IfOtherRepoPfxPasswordDiffers_True_ThrowsArgumentException()
    {
        // First call registers a repo for the same directory with a given password
        // Second call with same directory but different password → true branch → throws
        var (builder, services) = CreateBuilder();
        var directory = new DirectoryInfo(Path.GetTempPath());
        const string existingPassword = "existingPassword";
        const string newPassword = "differentPassword";

        // Register with existingPassword
        builder.PersistDataToDirectory(directory, existingPassword);

        // Now try with a different password — should throw ArgumentException
        var ex = Assert.Throws<ArgumentException>(() =>
            builder.PersistDataToDirectory(directory, newPassword));

        Assert.NotNull(ex.Message);
        Assert.Contains(directory.ToString(), ex.Message);
    }

    // ScenarioId: SCN-672d11b2
    [Fact]
    public void PersistDataToDirectory_IfOtherRepoPfxPasswordSame_False_ReturnsBuilderEarlyNoException()
    {
        // First call registers a repo; second call with same dir+password — false-branch, no exception
        var (builder, services) = CreateBuilder();
        var directory = new DirectoryInfo(Path.GetTempPath());
        const string password = "samePassword";

        builder.PersistDataToDirectory(directory, password);
        var countAfterFirst = services.Count(sd => sd.ServiceType == typeof(ICertificateRepository));

        // Should not throw; should return builder without adding more repos
        var result = builder.PersistDataToDirectory(directory, password);
        var countAfterSecond = services.Count(sd => sd.ServiceType == typeof(ICertificateRepository));

        Assert.Same(builder, result);
        // False-branch: passwords match, so we return early — no new repo registered
        Assert.Equal(countAfterFirst, countAfterSecond);
    }

    // ScenarioId: SCN-052c07b1
    [Fact]
    public void PersistDataToDirectory_NullBuilder_ThrowsArgumentNullException()
    {
        ILettuceEncryptServiceBuilder? builder = null;
        var directory = new DirectoryInfo(Path.GetTempPath());

        var ex = Assert.Throws<ArgumentNullException>(() =>
            builder!.PersistDataToDirectory(directory, "password"));

        Assert.Equal("builder", ex.ParamName);
        Assert.Contains("builder", ex.Message);
    }

    // ScenarioId: SCN-8b73c48c
    [Fact]
    public void PersistDataToDirectory_NullDirectory_ThrowsArgumentNullException()
    {
        var (builder, _) = CreateBuilder();
        DirectoryInfo? directory = null;

        var ex = Assert.Throws<ArgumentNullException>(() =>
            builder.PersistDataToDirectory(directory!, "password"));

        Assert.Equal("directory", ex.ParamName);
        Assert.Contains("directory", ex.Message);
    }

    // ScenarioId: SCN-d8f9558d
    [Fact]
    public void PersistDataToDirectory_SameDirectoryDifferentPassword_ThrowsArgumentExceptionWithMessage()
    {
        var (builder, _) = CreateBuilder();
        var directory = new DirectoryInfo(Path.GetTempPath());
        const string firstPassword = "firstPassword";
        const string secondPassword = "secondPassword";

        // Register the directory with first password
        builder.PersistDataToDirectory(directory, firstPassword);

        // Now try with a different password — should throw
        var ex = Assert.Throws<ArgumentException>(() =>
            builder.PersistDataToDirectory(directory, secondPassword));

        Assert.Contains("different password", ex.Message);
        Assert.Contains(directory.ToString(), ex.Message);
    }

    [Fact]
    public void PersistDataToDirectory_NullPfxPassword_RegistersServicesSuccessfully()
    {
        var (builder, services) = CreateBuilder();
        var directory = new DirectoryInfo(Path.GetTempPath());

        var result = builder.PersistDataToDirectory(directory, null);

        Assert.Same(builder, result);
        Assert.Contains(services, sd => sd.ServiceType == typeof(ICertificateRepository));
    }

    [Fact]
    public void PersistDataToDirectory_SameDirectoryBothNullPasswords_ReturnsBuilderEarly()
    {
        // Both existing and new use null password — passwords match, should return early
        var (builder, services) = CreateBuilder();
        var directory = new DirectoryInfo(Path.GetTempPath());

        builder.PersistDataToDirectory(directory, null);
        var countAfterFirst = services.Count(sd => sd.ServiceType == typeof(ICertificateRepository));

        var result = builder.PersistDataToDirectory(directory, null);
        var countAfterSecond = services.Count(sd => sd.ServiceType == typeof(ICertificateRepository));

        Assert.Same(builder, result);
        Assert.Equal(countAfterFirst, countAfterSecond);
    }
}
