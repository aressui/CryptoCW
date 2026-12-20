using System.Net;
using System.Net.Http.Headers;

namespace Client;

internal static class FileTransfer{
    internal static readonly TimeSpan IdleTimeout = TimeSpan.FromSeconds(
        int.TryParse(Environment.GetEnvironmentVariable("CRYPTOCW_IDLE_SECONDS"), out int seconds)
            && seconds is >= 1 and <= 3600 ? seconds : 15);

    public static async Task DownloadAsync(HttpClient http, HttpRequestMessage request, string path, TimeSpan? idleTimeout = null){
        TimeSpan interval = idleTimeout ?? IdleTimeout;
        using CancellationTokenSource timeout = new(interval);
        using HttpResponseMessage response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);

        if (response.StatusCode == HttpStatusCode.Unauthorized)
            throw new HttpRequestException("Сессия истекла", null, response.StatusCode);

        if (!response.IsSuccessStatusCode){
            string error = await response.Content.ReadAsStringAsync(timeout.Token);
            throw new HttpRequestException(Program.GetErrorMessage(error), null, response.StatusCode);
        }

        timeout.CancelAfter(Timeout.Infinite);
        await using Stream input = await response.Content.ReadAsStreamAsync();
        await using FileStream output = new(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, true);
        byte[] buffer = new byte[65536];

        while (true){
            timeout.CancelAfter(interval);
            int read;
            try{
                read = await input.ReadAsync(buffer, timeout.Token);
            }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested){
                throw new TimeoutException("Сервер перестал передавать данные. Скачивание отменено");
            }

            timeout.CancelAfter(Timeout.Infinite);
            if (read == 0)
                break;

            await output.WriteAsync(buffer.AsMemory(0, read));
        }
    }

    public static async Task<HttpResponseMessage> UploadAsync(HttpClient http, HttpRequestMessage request, string path, string name, Guid id){
        using CancellationTokenSource timeout = new(IdleTimeout);
        using MultipartFormDataContent form = new();
        await using FileStream stream = File.OpenRead(path);
        using UploadContent content = new(stream, timeout);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        form.Add(content, "file", name);
        request.Content = form;
        request.Headers.Add("Idempotency-Key", id.ToString());
        request.Headers.ExpectContinue = true;
        return await http.SendAsync(request, timeout.Token);
    }

    private sealed class UploadContent(Stream file, CancellationTokenSource timeout) : HttpContent{
        protected override bool TryComputeLength(out long length){
            length = file.Length;
            return true;
        }

        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context){
            byte[] buffer = new byte[65536];
            int read;
            while ((read = await file.ReadAsync(buffer, timeout.Token)) > 0){
                await stream.WriteAsync(buffer.AsMemory(0, read), timeout.Token);
                timeout.CancelAfter(IdleTimeout);
            }
        }
    }

    public static void Publish(string temporary, string destination, bool overwrite){
        try{
            File.Move(temporary, destination, overwrite);
        }
        catch (IOException) when (!overwrite && Path.Exists(destination)){
            throw new IOException("Во время скачивания путь оказался занят. Существующий файл сохранён");
        }
    }
}
