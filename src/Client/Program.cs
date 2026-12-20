using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Crypto.Abstractions;
using Crypto.Files;
using Crypto.Modes;
using Crypto.Padding;
using Crypto.RC6;
using Crypto.Serpent;

namespace Client;

public class Program{
    private static readonly HttpClient Http = new(){
        BaseAddress = new Uri("http://localhost:5288/"),
        Timeout = Timeout.InfiniteTimeSpan
    };

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private static string token = string.Empty;
    private static string login = string.Empty;

    private static long maxFileBytes;
    private static readonly Dictionary<(string Login, string Path), Guid> pending = new();

    public static async Task Main(){
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        Console.WriteLine("CryptoCW Client");

        while (true){
            try{
                if (string.IsNullOrEmpty(token)){
                    Console.WriteLine();
                    Console.WriteLine("1. Регистрация");
                    Console.WriteLine("2. Вход");
                    Console.WriteLine("0. Выход");

                    string choice = ReadValue("Выберите действие: ");
                    if (choice == "1")
                        await RegisterAsync();
                    else if (choice == "2")
                        await LoginAsync();
                    else if (choice == "0")
                        return;
                    else
                        Console.WriteLine("Неизвестная команда");
                }
                else if (!await RunMenuAsync())
                    return;
            }
            catch (InputClosedException){
                return;
            }
            catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.Unauthorized){
                ClearSession();
                Console.WriteLine("Сессия истекла. Войдите заново");
            }
            catch (OperationCanceledException){
                Console.WriteLine("Сервер не ответил вовремя. Повторите операцию");
            }
            catch (HttpRequestException ex){
                Console.WriteLine(ex.StatusCode == null ? "Не удалось связаться с сервером" : ex.Message);
            }
            catch (UnauthorizedAccessException){
                Console.WriteLine("Нет доступа к файлу или каталогу");
            }
            catch (PathTooLongException){
                Console.WriteLine("Путь к файлу слишком длинный");
            }
            catch (Exception exception){
                Console.WriteLine($"Ошибка: {exception.Message}");
            }
        }
    }

    private static void ClearSession(){
        token = string.Empty;
        login = string.Empty;
        maxFileBytes = 0;
    }

    private static async Task RegisterAsync(){
        string userLogin = ReadValue("Логин: ");
        string password = ReadPassword("Пароль: ");

        using CancellationTokenSource timeout = new(FileTransfer.IdleTimeout);
        using HttpResponseMessage response = await Http.PostAsJsonAsync("api/auth/register", new{
            login = userLogin,
            password
        }, timeout.Token);

        string result = await response.Content.ReadAsStringAsync();

        if (!response.IsSuccessStatusCode){
            Console.WriteLine($"Ошибка регистрации: {GetErrorMessage(result)}");
            return;
        }

        Console.WriteLine("Регистрация прошла успешно");
    }

    private static async Task LoginAsync(){
        string userLogin = ReadValue("Логин: ");
        string password = ReadPassword("Пароль: ");

        using CancellationTokenSource timeout = new(FileTransfer.IdleTimeout);
        using HttpResponseMessage response = await Http.PostAsJsonAsync("api/auth/login", new{
            login = userLogin,
            password
        }, timeout.Token);

        string result = await response.Content.ReadAsStringAsync();

        if (!response.IsSuccessStatusCode){
            Console.WriteLine(response.StatusCode == HttpStatusCode.Unauthorized
                ? "Неверный логин или пароль" : $"Ошибка входа: {GetErrorMessage(result)}");
            return;
        }

        AuthResponse? auth = JsonSerializer.Deserialize<AuthResponse>(result, JsonOptions);

        if (auth == null || string.IsNullOrWhiteSpace(auth.Token)){
            Console.WriteLine("Сервер вернул некорректный ответ");
            return;
        }

        token = auth.Token;
        login = auth.Login;
        maxFileBytes = auth.MaxFileBytes;

        Console.WriteLine($"Вы вошли как {login}");
        Console.WriteLine($"Срок действия токена: {auth.ExpiresAt.ToLocalTime()}");
    }

    private static async Task<bool> RunMenuAsync(){
        Console.WriteLine();
        Console.WriteLine($"Пользователь: {login}");
        Console.WriteLine("1. Зашифровать файл и загрузить на сервер");
        Console.WriteLine("2. Показать мои файлы");
        Console.WriteLine("3. Скачать и расшифровать файл");
        Console.WriteLine("4. Удалить файл");
        Console.WriteLine("5. Выйти из аккаунта");
        Console.WriteLine("0. Завершить работу");

        string choice = ReadValue("Выберите действие: ");

        if (choice == "1")
            await EncryptAndUploadAsync();
        else if (choice == "2")
            await ListFilesAsync();
        else if (choice == "3")
            await DownloadAndDecryptAsync();
        else if (choice == "4")
            await DeleteFileAsync();
        else if (choice == "5")
            await LogoutAsync();
        else if (choice == "0")
            return false;
        else
            Console.WriteLine("Неизвестная команда");
        return true;
    }

    private static async Task EncryptAndUploadAsync(){
        string inputPath = ReadPathValue("Путь к исходному файлу: ");

        if (!File.Exists(inputPath)){
            Console.WriteLine("Файл не найден");
            return;
        }

        if (maxFileBytes > 0 && new FileInfo(inputPath).Length > maxFileBytes){
            Console.WriteLine($"Размер файла превышает лимит {maxFileBytes / 1048576} МиБ");
            return;
        }

        var operation = (login, Path.GetFullPath(inputPath));
        if (pending.TryGetValue(operation, out Guid previous)){
            if (await ConfirmUploadAsync(previous)){
                pending.Remove(operation);
                Console.WriteLine("Предыдущая загрузка подтверждена. Для новой копии выберите файл ещё раз");
                return;
            }
        }

        ISymmetricCipher cipher = SelectCipher();
        byte[] key = ReadKey(cipher is RC6Cipher);

        EncryptionMode mode = SelectMode();
        PaddingMode padding = mode is EncryptionMode.ECB or EncryptionMode.CBC or EncryptionMode.PCBC ? SelectPadding() : PaddingMode.PKCS7;

        string encryptedPath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.bin");

        try{
            Console.WriteLine("Шифрование файла...");

            await FileCryptoService.EncryptFileAsync(inputPath, encryptedPath, cipher, key, mode, padding);

            Console.WriteLine("Шифрование завершено");
            Console.WriteLine("Загрузка на сервер...");

            Guid id = previous == Guid.Empty ? Guid.NewGuid() : previous;
            pending[operation] = id;

            try{
                using HttpRequestMessage request = CreateRequest(HttpMethod.Post, "api/files");
                string name = Path.GetFileName(inputPath) + ".cryp";
                using HttpResponseMessage response = await FileTransfer.UploadAsync(Http, request, encryptedPath, name, id);
                CheckSession(response);

                string result = await response.Content.ReadAsStringAsync();
                if (!response.IsSuccessStatusCode){
                    pending.Remove(operation);
                    Console.WriteLine(response.StatusCode == HttpStatusCode.RequestEntityTooLarge
                        ? "Слишком большой файл для сервера" : $"Ошибка загрузки: {GetErrorMessage(result)}");
                    return;
                }

                UploadResponse? uploaded = JsonSerializer.Deserialize<UploadResponse>(result, JsonOptions);
                if (uploaded == null || uploaded.Id == Guid.Empty)
                    throw new JsonException();

                pending.Remove(operation);
                ShowUploaded(uploaded.Id, uploaded.FileName, uploaded.Size);
            }
            catch (Exception ex) when (ex is HttpRequestException { StatusCode: null } or OperationCanceledException or JsonException or IOException){
                Console.WriteLine("Ответ на загрузку не получен. Проверяю список файлов");
                if (await ConfirmUploadAsync(id))
                    pending.Remove(operation);
                else
                    Console.WriteLine("Загрузка не подтверждена. Повторите операцию");
            }
        }
        finally{
            if (File.Exists(encryptedPath))
                File.Delete(encryptedPath);
        }
    }

    private static void ShowUploaded(Guid id, string name, long size){
        Console.WriteLine("Файл успешно загружен");
        Console.WriteLine($"ID: {id}");
        Console.WriteLine($"Имя: {name}");
        Console.WriteLine($"Размер: {size} байт");
    }

    private static async Task<bool> ConfirmUploadAsync(Guid id){
        var files = await GetFilesAsync();
        var file = files.FirstOrDefault(item => item.Id == id);
        if (file == null)
            return false;

        ShowUploaded(file.Id, file.FileName, file.Size);
        return true;
    }

    private static void CheckSession(HttpResponseMessage response){
        if (response.StatusCode == HttpStatusCode.Unauthorized)
            throw new HttpRequestException("Сессия истекла", null, response.StatusCode);
    }

    private static async Task<List<StoredFileInfo>> GetFilesAsync(){
        using HttpRequestMessage request = CreateRequest(HttpMethod.Get, "api/files");
        using CancellationTokenSource timeout = new(FileTransfer.IdleTimeout);
        using HttpResponseMessage response = await Http.SendAsync(request, timeout.Token);
        CheckSession(response);

        string result = await response.Content.ReadAsStringAsync();
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException($"Ошибка получения списка: {GetErrorMessage(result)}", null, response.StatusCode);

        return JsonSerializer.Deserialize<List<StoredFileInfo>>(result, JsonOptions) ?? throw new JsonException();
    }

    private static async Task ListFilesAsync(){
        var files = await GetFilesAsync();
        if (files.Count == 0){
            Console.WriteLine("На сервере пока нет файлов");
            return;
        }

        Console.WriteLine();
        Console.WriteLine($"Количество файлов: {files.Count}");

        foreach (StoredFileInfo file in files){
            Console.WriteLine("----------------------------------------");
            Console.WriteLine($"ID: {file.Id}");
            Console.WriteLine($"Имя: {file.FileName}");
            Console.WriteLine($"Размер: {file.Size} байт");
            Console.WriteLine($"Путь на сервере: {file.StoragePath}");
            Console.WriteLine($"Дата загрузки: {file.UploadedAt.ToLocalTime()}");
        }

        Console.WriteLine("----------------------------------------");
    }

    private static async Task DownloadAndDecryptAsync(){
        string idText = ReadValue("Введите ID файла: ");

        if (!Guid.TryParse(idText, out Guid id)){
            Console.WriteLine("Некорректный ID файла");
            return;
        }

        ISymmetricCipher cipher = SelectCipher();
        byte[] key = ReadKey(cipher is RC6Cipher);
        string outputPath = ReadPathValue("Путь для сохранения расшифрованного файла: ");

        if (string.IsNullOrWhiteSpace(outputPath)){
            Console.WriteLine("Путь не указан");
            return;
        }

        string? directory = Path.GetDirectoryName(Path.GetFullPath(outputPath));

        if (directory == null || !Directory.Exists(directory)){
            Console.WriteLine("Указанная папка не существует");
            return;
        }

        if (Directory.Exists(outputPath)){
            Console.WriteLine("Укажите имя файла, выбран каталог");
            return;
        }

        bool allowOverwrite = File.Exists(outputPath);
        if (allowOverwrite){
            string overwrite = ReadValue("Файл уже существует. Перезаписать? (да/нет): ");

            if (!overwrite.Equals("да", StringComparison.OrdinalIgnoreCase)){
                Console.WriteLine("Операция отменена");
                return;
            }
        }

        string encryptedPath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.bin");
        string decryptedPath = Path.Combine(directory, $".cryptocw-{Guid.NewGuid():N}.tmp");

        try{
            using HttpRequestMessage request = CreateRequest(HttpMethod.Get, $"api/files/{id}");
            Console.WriteLine("Скачивание файла...");
            try{
                await FileTransfer.DownloadAsync(Http, request, encryptedPath);
            }
            catch (HttpIOException){
                Console.WriteLine("Соединение прервано. Файл не сохранён");
                return;
            }

            Console.WriteLine("Расшифрование файла...");

            await FileCryptoService.DecryptFileAsync(encryptedPath, decryptedPath, cipher, key);
            FileTransfer.Publish(decryptedPath, outputPath, allowOverwrite);

            Console.WriteLine($"Файл успешно расшифрован: {outputPath}");
        }
        finally{
            if (File.Exists(encryptedPath))
                File.Delete(encryptedPath);

            if (File.Exists(decryptedPath))
                File.Delete(decryptedPath);
        }
    }

    private static string ReadPathValue(string message){
        string path = ReadValue(message);

        if (path.Length >= 2 && path.StartsWith("\"") && path.EndsWith("\"")){
            path = path[1..^1];
        }

        return path;
    }

    private static async Task DeleteFileAsync(){
        string idText = ReadValue("Введите ID файла: ");

        if (!Guid.TryParse(idText, out Guid id)){
            Console.WriteLine("Некорректный ID файла");
            return;
        }

        string confirmation = ReadValue("Вы действительно хотите удалить файл? (да/нет): ");

        if (!confirmation.Equals("да", StringComparison.OrdinalIgnoreCase)){
            Console.WriteLine("Операция отменена");
            return;
        }

        using HttpRequestMessage request = CreateRequest(HttpMethod.Delete, $"api/files/{id}");
        using CancellationTokenSource timeout = new(FileTransfer.IdleTimeout);
        using HttpResponseMessage response = await Http.SendAsync(request, timeout.Token);
        CheckSession(response);

        string result = await response.Content.ReadAsStringAsync();

        if (!response.IsSuccessStatusCode){
            Console.WriteLine($"Ошибка удаления: {GetErrorMessage(result)}");
            return;
        }

        Console.WriteLine("Файл успешно удалён");
    }

    private static async Task LogoutAsync(){
        using HttpRequestMessage request = CreateRequest(HttpMethod.Post, "api/auth/logout");
        using CancellationTokenSource timeout = new(FileTransfer.IdleTimeout);
        try{
            using HttpResponseMessage response = await Http.SendAsync(request, timeout.Token);
            if (response.IsSuccessStatusCode || response.StatusCode == HttpStatusCode.Unauthorized)
                Console.WriteLine("Вы вышли из аккаунта");
            else
                Console.WriteLine("Выход выполнен локально. Отзыв токена на сервере не подтверждён");
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException){
            Console.WriteLine("Выход выполнен локально. Отзыв токена на сервере не подтверждён");
        }
        finally{
            ClearSession();
        }
    }

    private static HttpRequestMessage CreateRequest(HttpMethod method, string path){
        HttpRequestMessage request = new(method, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return request;
    }

    private static ISymmetricCipher SelectCipher(){
        while (true){
            Console.WriteLine();
            Console.WriteLine("Выберите алгоритм:");
            Console.WriteLine("1. RC6");
            Console.WriteLine("2. Serpent");

            string choice = ReadValue("Ваш выбор: ");

            if (choice == "1")
                return new RC6Cipher();

            if (choice == "2")
                return new SerpentCipher();

            Console.WriteLine("Некорректный выбор");
        }
    }

    private static byte[] ReadKey(bool isRc6){
        while (true){
            string keyText = ReadValue("Введите ключ в HEX: ");
            keyText = keyText.Replace(" ", "").Replace("-", "");

            try{
                byte[] key = Convert.FromHexString(keyText);

                if (isRc6 && key.Length >= 1 && key.Length <= 255)
                    return key;

                if (!isRc6 && key.Length is 16 or 24 or 32)
                    return key;

                Console.WriteLine(isRc6
                    ? "Для RC6 длина ключа должна быть от 1 до 255 байт"
                    : "Для Serpent ключ должен иметь длину 16, 24 или 32 байта");
            }
            catch (FormatException){
                Console.WriteLine("Ключ должен содержать только шестнадцатеричные символы");
            }
        }
    }

    private static EncryptionMode SelectMode(){
        while (true){
            Console.WriteLine();
            Console.WriteLine("Выберите режим шифрования:");

            EncryptionMode[] modes = Enum.GetValues<EncryptionMode>();

            for (int i = 0; i < modes.Length; i++)
                Console.WriteLine($"{i + 1}. {modes[i]}");

            string choice = ReadValue("Ваш выбор: ");

            if (int.TryParse(choice, out int number) && number >= 1 && number <= modes.Length)
                return modes[number - 1];

            Console.WriteLine("Некорректный выбор");
        }
    }

    private static PaddingMode SelectPadding(){
        while (true){
            Console.WriteLine();
            Console.WriteLine("Выберите способ дополнения блока:");

            PaddingMode[] modes = Enum.GetValues<PaddingMode>();

            for (int i = 0; i < modes.Length; i++)
                Console.WriteLine($"{i + 1}. {modes[i]}");

            string choice = ReadValue("Ваш выбор: ");

            if (int.TryParse(choice, out int number) && number >= 1 && number <= modes.Length)
                return modes[number - 1];

            Console.WriteLine("Некорректный выбор");
        }
    }

    private sealed class InputClosedException : Exception{}

    private static string ReadValue(string message){
        Console.Write(message);
        return Console.ReadLine()?.Trim() ?? throw new InputClosedException();
    }

    private static string ReadPassword(string message){
        Console.Write(message);
        if (Console.IsInputRedirected)
            return Console.ReadLine() ?? throw new InputClosedException();

        var password = new System.Text.StringBuilder();

        while (true){
            ConsoleKeyInfo key = Console.ReadKey(true);

            if (key.Key == ConsoleKey.Enter){
                Console.WriteLine();
                return password.ToString();
            }

            if (key.Key == ConsoleKey.Backspace){
                if (password.Length > 0){
                    password.Length--;
                    Console.Write("\b \b");
                }

                continue;
            }

            if (!char.IsControl(key.KeyChar)){
                password.Append(key.KeyChar);
                Console.Write("*");
            }
        }
    }

    internal static string GetErrorMessage(string response){
        if (string.IsNullOrWhiteSpace(response))
            return "Сервер вернул ошибку";

        try{
            using JsonDocument document = JsonDocument.Parse(response);

            if (document.RootElement.TryGetProperty("message", out JsonElement message))
                return message.GetString() ?? response;
        }
        catch (JsonException){
        }

        return response;
    }

    private class AuthResponse{
        public string Token { get; set; } = string.Empty;
        public string Login { get; set; } = string.Empty;
        public long MaxFileBytes { get; set; }
        public DateTime ExpiresAt { get; set; }
    }

    private class UploadResponse{
        public Guid Id { get; set; }
        public string FileName { get; set; } = string.Empty;
        public long Size { get; set; }
    }

    private class StoredFileInfo{
        public Guid Id { get; set; }
        public string FileName { get; set; } = string.Empty;
        public string StoragePath { get; set; } = string.Empty;
        public long Size { get; set; }
        public DateTime UploadedAt { get; set; }
    }
}