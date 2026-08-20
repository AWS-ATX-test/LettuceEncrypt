// Copyright (c) Nate McMaster.
// Licensed under the Apache License, Version 2.0. See License.txt in the project root for license information.

using System;
using System.IO;
using System.Linq;
using LettuceEncrypt;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace LettuceEncrypt.UnitTests;

public class FileSystemStorageExtensionsTests : IDisposable
{
    private readonly string _tempDir;
    private readonly DirectoryInfo _directory;

    public FileSystemStorageExtensionsTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "LettuceEncryptTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
        _directory = new DirectoryInfo(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    private ILettuceEncryptServiceBuilder CreateBuilder()
    {
        var services = new ServiceCollection();
        return services.AddLettuceEncrypt();
    }

    private static int CountFileSystemCertRepoRegistrations(ILettuceEncryptServiceBuilder builder)
    {
        return builder.Services
            .Count(d => d.ServiceType == typeof(ICertificateRepository)
                        && d.ImplementationInstance != null
                        && d.ImplementationInstance.GetType().Name == "FileSystemCertificateRepository");
    }

    // ScenarioId: SCN-4d7f7a5b
    [Fact]
    public void PersistDataToDirectory_HappyPath_ReturnsBuilderAndRegistersFileSystemRepo()
    {
        var builder = CreateBuilder();

        var result = builder.PersistDataToDirectory(_directory, "mypassword");

        Assert.NotNull(result);
        Assert.Same(builder, result);
        // Verify that a FileSystemCertificateRepository was added as ICertificateRepository
        int certRepoCount = CountFileSystemCertRepoRegistrations(result);
        Assert.True(certRepoCount >= 1, "FileSystemCertificateRepository should be registered as ICertificateRepository");
    }

    // ScenarioId: SCN-8e3b009c
    [Fact]
    public void PersistDataToDirectory_IfOtherRepoRootDirEqualsDirectory_True_ReturnsSameBuilderWithoutDuplicate()
    {
        var builder = CreateBuilder();

        // First call adds the repo
        builder.PersistDataToDirectory(_directory, "mypassword");

        int countBefore = CountFileSystemCertRepoRegistrations(builder);

        // Second call with same directory and same password → hits the true-branch → returns early
        var result = builder.PersistDataToDirectory(_directory, "mypassword");

        int countAfter = CountFileSystemCertRepoRegistrations(result);

        Assert.NotNull(result);
        // True branch: returns without adding a duplicate registration
        Assert.Equal(countBefore, countAfter);
    }

    // ScenarioId: SCN-78124993
    [Fact]
    public void PersistDataToDirectory_IfOtherRepoRootDirEqualsDirectory_False_AddsNewRepo()
    {
        var builder = CreateBuilder();

        var tempDir2 = Path.Combine(Path.GetTempPath(), "LettuceEncryptTests2_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir2);
        var directory2 = new DirectoryInfo(tempDir2);

        try
        {
            // First call adds repo for _directory
            builder.PersistDataToDirectory(_directory, "mypassword");

            int countBefore = CountFileSystemCertRepoRegistrations(builder);

            // Second call with different directory → false-branch: a new repo is added
            var result = builder.PersistDataToDirectory(directory2, "mypassword");

            int countAfter = CountFileSystemCertRepoRegistrations(result);

            Assert.NotNull(result);
            // False branch: a new registration is added because directories differ
            Assert.True(countAfter > countBefore);
        }
        finally
        {
            try { Directory.Delete(tempDir2, recursive: true); } catch { }
        }
    }

    // ScenarioId: SCN-1639b4b9
    [Fact]
    public void PersistDataToDirectory_IfOtherRepoPfxPasswordNotEqualPfxPassword_True_ThrowsArgumentException()
    {
        var builder = CreateBuilder();

        // First call registers repo with "passwordA"
        builder.PersistDataToDirectory(_directory, "passwordA");

        // Second call same directory but different password → PfxPassword != pfxPassword → true-branch → throws
        var ex = Assert.Throws<ArgumentException>(() =>
            builder.PersistDataToDirectory(_directory, "passwordB"));

        Assert.NotNull(ex);
        Assert.Contains(_directory.ToString(), ex.Message);
    }

    // ScenarioId: SCN-672d11b2
    [Fact]
    public void PersistDataToDirectory_IfOtherRepoPfxPasswordEqualsPfxPassword_False_ReturnsBuilderWithoutThrowing()
    {
        var builder = CreateBuilder();

        // First call registers repo with "samePassword"
        builder.PersistDataToDirectory(_directory, "samePassword");

        int countBefore = CountFileSystemCertRepoRegistrations(builder);

        // Second call with same directory and same password → PfxPassword == pfxPassword → false branch (no throw) → returns early
        var result = builder.PersistDataToDirectory(_directory, "samePassword");

        int countAfter = CountFileSystemCertRepoRegistrations(result);

        Assert.NotNull(result);
        // No exception thrown, no duplicate added
        Assert.Equal(countBefore, countAfter);
    }

    // ScenarioId: SCN-052c07b1
    [Fact]
    public void PersistDataToDirectory_NullBuilder_ThrowsArgumentNullException()
    {
        ILettuceEncryptServiceBuilder? builder = null;

        var ex = Assert.Throws<ArgumentNullException>(() =>
            builder!.PersistDataToDirectory(_directory, "password"));

        Assert.Equal("builder", ex.ParamName);
        Assert.Contains("builder", ex.Message);
    }

    // ScenarioId: SCN-8b73c48c
    [Fact]
    public void PersistDataToDirectory_NullDirectory_ThrowsArgumentNullException()
    {
        var builder = CreateBuilder();

        var ex = Assert.Throws<ArgumentNullException>(() =>
            builder.PersistDataToDirectory(null!, "password"));

        Assert.Equal("directory", ex.ParamName);
        Assert.Contains("directory", ex.Message);
    }

    // ScenarioId: SCN-d8f9558d
    [Fact]
    public void PersistDataToDirectory_SameDirectoryDifferentPassword_ThrowsArgumentExceptionWithCorrectMessage()
    {
        var builder = CreateBuilder();

        // Register with "pass1"
        builder.PersistDataToDirectory(_directory, "pass1");

        // Register again with same directory but "pass2"
        var ex = Assert.Throws<ArgumentException>(() =>
            builder.PersistDataToDirectory(_directory, "pass2"));

        Assert.NotNull(ex);
        Assert.Contains("different password", ex.Message);
        Assert.Contains(_directory.ToString(), ex.Message);
    }

    [Fact]
    public void PersistDataToDirectory_RegistersICertificateSourceWithFileSystemRepo()
    {
        var builder = CreateBuilder();

        builder.PersistDataToDirectory(_directory, null);

        var certSourceDescriptors = builder.Services
            .Where(d => d.ServiceType == typeof(ICertificateSource)
                        && d.ImplementationInstance != null
                        && d.ImplementationInstance.GetType().Name == "FileSystemCertificateRepository")
            .ToList();

        Assert.NotEmpty(certSourceDescriptors);
        Assert.Single(certSourceDescriptors);
    }

    [Fact]
    public void PersistDataToDirectory_NullPfxPassword_DoesNotThrow()
    {
        var builder = CreateBuilder();

        var result = builder.PersistDataToDirectory(_directory, null);

        Assert.NotNull(result);
        Assert.Same(builder, result);
        Assert.True(CountFileSystemCertRepoRegistrations(result) >= 1);
    }
}
