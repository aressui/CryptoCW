using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.FileProviders;
using Server.Data;

namespace App.Tests;

public class FileRepositoryTests : IDisposable{
    private readonly string directory = Directory.CreateTempSubdirectory("cryptocw-").FullName;
    private readonly Guid user = Guid.NewGuid();
    private readonly Guid id = Guid.NewGuid();
    private readonly FileRepository files;

    public FileRepositoryTests(){
        files = new FileRepository(new TestEnvironment{ ContentRootPath = directory });
    }

    [Fact]
    public async Task ConcurrentRetriesShouldCreateOneFile(){
        byte[] data = new byte[65537];
        data[^1] = 123;
        var uploads = await Task.WhenAll(
            files.SaveAsync(user, id, "test.cryp", new MemoryStream(data)),
            files.SaveAsync(user, id, "test.cryp", new MemoryStream(data))
        );

        Assert.All(uploads, file => Assert.Equal(id, file?.Id));
        var stored = Assert.Single(await files.GetAllAsync(user));
        Assert.Equal(data, File.ReadAllBytes(stored.StoragePath));
        Assert.Equal(2, Directory.GetFiles(directory, "*", SearchOption.AllDirectories).Length);
    }

    [Fact]
    public async Task ReusedIdShouldNotOverwriteExistingData(){
        var saved = await files.SaveAsync(user, id, "a", new MemoryStream([1, 2]));
        Assert.NotNull(saved);
        Assert.Null(await files.SaveAsync(user, id, "a", new MemoryStream([1, 3])));
        Assert.Null(await files.SaveAsync(user, id, "a", new MemoryStream([1, 2, 3])));
        Assert.Null(await files.SaveAsync(user, id, "b", new MemoryStream([1, 2])));
        Assert.Equal(new byte[] { 1, 2 }, File.ReadAllBytes(saved.StoragePath));
    }

    [Fact]
    public async Task DuplicateNamesShouldRemainIndependent(){
        Guid second = Guid.NewGuid();
        await files.SaveAsync(user, id, "a", new MemoryStream([1]));
        await files.SaveAsync(user, second, "a", new MemoryStream([2]));

        Assert.Equal(2, (await files.GetAllAsync(user)).Count);
        Assert.True(await files.DeleteAsync(user, id));
        Assert.Equal(second, Assert.Single(await files.GetAllAsync(user)).Id);
    }

    [Fact]
    public async Task UploadIdsShouldBeScopedToOwner(){
        Guid other = Guid.NewGuid();
        await files.SaveAsync(user, id, "a", new MemoryStream([1]));
        Assert.Null(await files.GetByIdAsync(other, id));
        Assert.False(await files.DeleteAsync(other, id));
        await files.SaveAsync(other, id, "a", new MemoryStream([2]));
        Assert.Equal(new byte[] { 1 }, File.ReadAllBytes(Assert.Single(await files.GetAllAsync(user)).StoragePath));
        Assert.Equal(new byte[] { 2 }, File.ReadAllBytes(Assert.Single(await files.GetAllAsync(other)).StoragePath));
    }

    [Fact]
    public async Task ListShouldShowCurrentSize(){
        var saved = await files.SaveAsync(user, id, "a", new MemoryStream([1, 2]));
        Assert.NotNull(saved);
        File.WriteAllBytes(saved.StoragePath, [1]);
        Assert.Equal(1, Assert.Single(await files.GetAllAsync(user)).Size);
        Assert.Equal(1, (await files.GetByIdAsync(user, id))?.Size);
    }

    [Fact]
    public async Task InterruptedWriteShouldAllowRetry(){
        await Assert.ThrowsAsync<IOException>(() => files.SaveAsync(user, id, "a", new BrokenStream()));
        Assert.Empty(Directory.GetFiles(directory, "*", SearchOption.AllDirectories));
        Assert.NotNull(await files.SaveAsync(user, id, "a", new MemoryStream([1])));
    }

    private sealed class BrokenStream : MemoryStream{
        public override async Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken){
            await destination.WriteAsync(new byte[] { 1 }, cancellationToken);
            throw new IOException("Запись прервана");
        }
    }

    private sealed class TestEnvironment : IWebHostEnvironment{
        public string ApplicationName { get; set; } = "App.Tests";
        public string EnvironmentName { get; set; } = "Test";
        public string ContentRootPath { get; set; } = "";
        public string WebRootPath { get; set; } = "";
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
        public IFileProvider WebRootFileProvider { get; set; } = new NullFileProvider();
    }

    public void Dispose() => Directory.Delete(directory, true);
}
