using System.Net;
using Client;

namespace App.Tests;

public class FileTransferTests : IDisposable{
    private readonly string directory = Directory.CreateTempSubdirectory("cryptocw-").FullName;

    [Fact]
    public void FileCreatedDuringDownloadShouldSurvive(){
        string temporary = Path.Combine(directory, "download.tmp");
        string target = Path.Combine(directory, "result.txt");
        File.WriteAllText(temporary, "download");
        File.WriteAllText(target, "other file");

        Assert.Throws<IOException>(() => FileTransfer.Publish(temporary, target, false));
        Assert.Equal("other file", File.ReadAllText(target));
    }

    [Fact]
    public void ConfirmedOverwriteShouldReplaceFile(){
        string temporary = Path.Combine(directory, "download.tmp");
        string target = Path.Combine(directory, "result.txt");
        File.WriteAllText(temporary, "download");
        File.WriteAllText(target, "old");

        FileTransfer.Publish(temporary, target, true);
        Assert.Equal("download", File.ReadAllText(target));
        Assert.False(File.Exists(temporary));
    }

    [Fact]
    public async Task DownloadShouldContinueWhileBytesArrive(){
        using HttpClient http = new(new Handler(new SlowStream(100)));
        using HttpRequestMessage request = new(HttpMethod.Get, "http://localhost/test");
        string path = Path.Combine(directory, "slow.bin");
        await FileTransfer.DownloadAsync(http, request, path, TimeSpan.FromMilliseconds(500));
        Assert.Equal(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }, File.ReadAllBytes(path));
    }

    [Fact]
    public async Task StalledDownloadShouldTimeOutAndReleaseFile(){
        using HttpClient http = new(new Handler(new SlowStream(5000)));
        using HttpRequestMessage request = new(HttpMethod.Get, "http://localhost/test");
        string path = Path.Combine(directory, "partial.bin");
        await Assert.ThrowsAsync<TimeoutException>(() =>
            FileTransfer.DownloadAsync(http, request, path, TimeSpan.FromMilliseconds(200)));

        using FileStream file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.None);
        Assert.Equal(1, file.Length);
    }

    private sealed class Handler(Stream body) : HttpMessageHandler{
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken){
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK){
                Content = new StreamContent(body)
            });
        }
    }

    private sealed class SlowStream(int delay) : MemoryStream(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }){
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default){
            if (Position > 0 && Position < Length)
                await Task.Delay(delay, cancellationToken);

            return await base.ReadAsync(buffer[..1], cancellationToken);
        }
    }

    public void Dispose() => Directory.Delete(directory, true);
}
