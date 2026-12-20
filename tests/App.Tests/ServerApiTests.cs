using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Server.Models;

namespace App.Tests;

public class ServerApiTests(ServerFixture server) : IClassFixture<ServerFixture>{
    private const string Password = "Temporary-test-23";

    [Fact]
    public async Task RegistrationShouldValidateCredentialsAndKeepLoginUnique(){
        using HttpClient client = server.CreateClient();
        using var invalid = await client.PostAsJsonAsync("auth/register", new { login = "ab", password = Password });
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);

        using var shortPassword = await client.PostAsJsonAsync("auth/register", new { login = "alex", password = "short" });
        Assert.Equal(HttpStatusCode.BadRequest, shortPassword.StatusCode);

        await RegisterAsync(client, "alex");
        using var duplicate = await client.PostAsJsonAsync("auth/register", new { login = " ALEX ", password = "different-password" });
        Assert.Equal(HttpStatusCode.Conflict, duplicate.StatusCode);

        using var wrong = await client.PostAsJsonAsync("auth/login", new { login = "alex", password = "different-password" });
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        await LoginAsync(client, "alex");
    }

    [Fact]
    public async Task LogoutShouldRevokeOnlyTheCurrentSession(){
        using HttpClient first = server.CreateClient();
        using HttpClient second = server.CreateClient();
        using var anonymous = await first.GetAsync("files");
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);

        await RegisterAsync(first, "sessions");
        await LoginAsync(first, "sessions");
        await LoginAsync(second, "sessions");
        var me = await first.GetFromJsonAsync<JsonElement>("auth/me");
        Assert.Equal("sessions", me.GetProperty("login").GetString());

        using var logout = await first.PostAsync("auth/logout", null);
        Assert.Equal(HttpStatusCode.OK, logout.StatusCode);
        using var revoked = await first.GetAsync("files");
        Assert.Equal(HttpStatusCode.Unauthorized, revoked.StatusCode);

        using var active = await second.GetAsync("files");
        Assert.Equal(HttpStatusCode.OK, active.StatusCode);
    }

    [Fact]
    public async Task OnlyOwnerShouldSeeDownloadAndDeleteFile(){
        using HttpClient owner = server.CreateClient();
        using HttpClient other = server.CreateClient();
        await RegisterAsync(owner, "owner");
        await RegisterAsync(other, "other");
        await LoginAsync(owner, "owner");
        await LoginAsync(other, "other");

        byte[] data = [1, 2, 255, 0, 0];
        using var upload = await UploadAsync(owner, data);
        Assert.Equal(HttpStatusCode.OK, upload.StatusCode);
        Guid id = (await upload.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();
        var file = Assert.Single((await owner.GetFromJsonAsync<StoredFile[]>("files"))!);
        Assert.Equal(id, file.Id);
        Assert.Equal("demo.cryp", file.FileName);
        Assert.Equal(data.Length, file.Size);
        Assert.True(Path.IsPathFullyQualified(file.StoragePath));
        Assert.Empty((await other.GetFromJsonAsync<StoredFile[]>("files"))!);

        using var foreignDownload = await other.GetAsync($"files/{id}");
        using var foreignDelete = await other.DeleteAsync($"files/{id}");
        Assert.Equal(HttpStatusCode.NotFound, foreignDownload.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, foreignDelete.StatusCode);
        Assert.Equal(data, await owner.GetByteArrayAsync($"files/{id}"));

        using var deleted = await owner.DeleteAsync($"files/{id}");
        Assert.Equal(HttpStatusCode.OK, deleted.StatusCode);
        using var missing = await owner.GetAsync($"files/{id}");
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        Assert.Empty((await owner.GetFromJsonAsync<StoredFile[]>("files"))!);
        Assert.False(File.Exists(file.StoragePath));
    }

    [Fact]
    public async Task UploadShouldRespectContainerLimitAndHandleRetries(){
        using HttpClient client = server.CreateClient();
        await RegisterAsync(client, "upload");
        AuthResponse auth = await LoginAsync(client, "upload");
        Assert.Equal(1024 * 1024, auth.MaxFileBytes);

        const int maxOverhead = 25 + 16 + 16 + 32;
        byte[] data = new byte[auth.MaxFileBytes + maxOverhead];
        data[^1] = 123;
        Guid id = Guid.NewGuid();
        using var first = await UploadAsync(client, data, id);
        using var retry = await UploadAsync(client, data, id);
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal(HttpStatusCode.OK, retry.StatusCode);
        Assert.Equal(id, (await retry.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid());

        using var conflict = await UploadAsync(client, [1, 2], id);
        Assert.Equal(HttpStatusCode.Conflict, conflict.StatusCode);
        using var oversized = await UploadAsync(client, new byte[data.Length + 1]);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, oversized.StatusCode);

        var stored = Assert.Single((await client.GetFromJsonAsync<StoredFile[]>("files"))!);
        Assert.Equal(id, stored.Id);
        Assert.Equal(data, await client.GetByteArrayAsync($"files/{id}"));
    }

    private static async Task RegisterAsync(HttpClient client, string login){
        using var response = await client.PostAsJsonAsync("auth/register", new { login, password = Password });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static async Task<AuthResponse> LoginAsync(HttpClient client, string login){
        using var response = await client.PostAsJsonAsync("auth/login", new { login, password = Password });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var auth = await response.Content.ReadFromJsonAsync<AuthResponse>();
        Assert.NotNull(auth);
        Assert.False(string.IsNullOrWhiteSpace(auth.Token));
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auth.Token);
        return auth;
    }

    private static async Task<HttpResponseMessage> UploadAsync(HttpClient client, byte[] data, Guid? id = null){
        using var request = new HttpRequestMessage(HttpMethod.Post, "files");
        if (id.HasValue)
            request.Headers.Add("Idempotency-Key", id.Value.ToString());

        using var form = new MultipartFormDataContent();
        form.Add(new ByteArrayContent(data), "file", "demo.cryp");
        request.Content = form;
        return await client.SendAsync(request);
    }
}

public class ServerFixture : IAsyncLifetime{
    private readonly string directory = Directory.CreateTempSubdirectory("cryptocw-api-").FullName;
    private readonly Process server = new();
    private readonly TaskCompletionSource<Uri> address = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private Uri? baseAddress;
    private bool started;

    public async Task InitializeAsync(){
        server.StartInfo = new ProcessStartInfo("dotnet"){
            WorkingDirectory = directory,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            ArgumentList = {
                Path.Combine(AppContext.BaseDirectory, "Server.dll"),
                "--contentRoot", directory,
                "--urls", "http://127.0.0.1:0",
                "--MaxFileSizeMiB", "1",
                "--Logging:LogLevel:Microsoft.Hosting.Lifetime", "Information",
                "--Logging:Console:FormatterName", "Simple",
                "--Logging:Console:FormatterOptions:ColorBehavior", "Disabled"
            }
        };
        server.StartInfo.Environment["ASPNETCORE_TEMP"] = directory;
        server.OutputDataReceived += (_, args) => {
            const string prefix = "Now listening on: ";
            if (args.Data == null){
                address.TrySetException(new InvalidOperationException("Сервер завершился до запуска"));
                return;
            }

            int index = args.Data.IndexOf(prefix, StringComparison.Ordinal);
            if (index >= 0 && Uri.TryCreate(args.Data[(index + prefix.Length)..].Trim(), UriKind.Absolute, out var uri)
                && uri.Host == "127.0.0.1")
                address.TrySetResult(uri);
        };

        started = server.Start();
        server.BeginOutputReadLine();
        var url = await address.Task.WaitAsync(TimeSpan.FromSeconds(20));
        baseAddress = new Uri(url, "/api/");
    }

    public HttpClient CreateClient() => new(){
        BaseAddress = baseAddress,
        Timeout = TimeSpan.FromSeconds(15)
    };

    public async Task DisposeAsync(){
        if (started && !server.HasExited){
            server.Kill();
            await server.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
        }

        server.Dispose();
        Directory.Delete(directory, true);
    }
}
