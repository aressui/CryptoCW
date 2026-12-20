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
        BaseAddress = new Uri("http://localhost:5288/")
    };

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private static string token = string.Empty;
    private static string login = string.Empty;

    public static async Task Main(){
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        Console.WriteLine("CryptoCW Client");

        while (string.IsNullOrEmpty(token)){
            Console.WriteLine();
            Console.WriteLine("1. Регистрация");
            Console.WriteLine("2. Вход");
            Console.WriteLine("0. Выход");

            string choice = ReadValue("Выберите действие: ");

            try{
                if (choice == "1")
                    await RegisterAsync();
                else if (choice == "2")
                    await LoginAsync();
                else if (choice == "0")
                    return;
                else
                    Console.WriteLine("Неизвестная команда");
            }
            catch (Exception exception){
                Console.WriteLine($"Ошибка: {exception.Message}");
            }
        }

        await RunMenuAsync();
    }

    private static async Task RegisterAsync(){
        string userLogin = ReadValue("Логин: ");
        string password = ReadPassword("Пароль: ");

        using HttpResponseMessage response = await Http.PostAsJsonAsync("api/auth/register", new{
            login = userLogin,
            password
        });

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

        using HttpResponseMessage response = await Http.PostAsJsonAsync("api/auth/login", new{
            login = userLogin,
            password
        });

        string result = await response.Content.ReadAsStringAsync();

        if (!response.IsSuccessStatusCode){
            Console.WriteLine($"Ошибка входа: {GetErrorMessage(result)}");
            return;
        }

        AuthResponse? auth = JsonSerializer.Deserialize<AuthResponse>(result, JsonOptions);

        if (auth == null || string.IsNullOrWhiteSpace(auth.Token)){
            Console.WriteLine("Сервер вернул некорректный ответ");
            return;
        }

        token = auth.Token;
        login = auth.Login;

        Console.WriteLine($"Вы вошли как {login}");
        Console.WriteLine($"Срок действия токена: {auth.ExpiresAt.ToLocalTime()}");
    }

    private static async Task RunMenuAsync(){
        while (!string.IsNullOrEmpty(token)){
            Console.WriteLine();
            Console.WriteLine($"Пользователь: {login}");
            Console.WriteLine("1. Зашифровать файл и загрузить на сервер");
            Console.WriteLine("2. Показать мои файлы");
            Console.WriteLine("3. Скачать и расшифровать файл");
            Console.WriteLine("4. Удалить файл");
            Console.WriteLine("5. Выйти из аккаунта");
            Console.WriteLine("0. Завершить работу");

            string choice = ReadValue("Выберите действие: ");

            try{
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
                    return;
                else
                    Console.WriteLine("Неизвестная команда");
            }
            catch (Exception exception){
                Console.WriteLine($"Ошибка: {exception.Message}");
            }
        }
    }

    private static async Task EncryptAndUploadAsync(){
        string inputPath = ReadPathValue("Путь к исходному файлу: ");

        if (!File.Exists(inputPath)){
            Console.WriteLine("Файл не найден");
            return;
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

            using HttpRequestMessage request = CreateRequest(HttpMethod.Post, "api/files");
            using MultipartFormDataContent form = new();
            await using FileStream fileStream = File.OpenRead(encryptedPath);
            using StreamContent fileContent = new(fileStream);

            fileContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            form.Add(fileContent, "file", $"{Path.GetFileName(inputPath)}.cryp");
            request.Content = form;

            using HttpResponseMessage response = await Http.SendAsync(request);
            string result = await response.Content.ReadAsStringAsync();

            if (!response.IsSuccessStatusCode){
                Console.WriteLine($"Ошибка загрузки: {GetErrorMessage(result)}");
                return;
            }

            UploadResponse? uploaded = JsonSerializer.Deserialize<UploadResponse>(result, JsonOptions);

            Console.WriteLine("Файл успешно загружен");
            if (uploaded != null){
                Console.WriteLine($"ID: {uploaded.Id}");
                Console.WriteLine($"Имя: {uploaded.FileName}");
                Console.WriteLine($"Размер: {uploaded.Size} байт");
            }
        }
        finally{
            if (File.Exists(encryptedPath))
                File.Delete(encryptedPath);
        }
    }

    private static async Task ListFilesAsync(){
        using HttpRequestMessage request = CreateRequest(HttpMethod.Get, "api/files");
        using HttpResponseMessage response = await Http.SendAsync(request);

        string result = await response.Content.ReadAsStringAsync();

        if (!response.IsSuccessStatusCode){
            Console.WriteLine($"Ошибка получения списка: {GetErrorMessage(result)}");
            return;
        }

        List<StoredFileInfo>? files = JsonSerializer.Deserialize<List<StoredFileInfo>>(result, JsonOptions);

        if (files == null || files.Count == 0){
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

        if (File.Exists(outputPath)){
            string overwrite = ReadValue("Файл уже существует. Перезаписать? (да/нет): ");

            if (!overwrite.Equals("да", StringComparison.OrdinalIgnoreCase)){
                Console.WriteLine("Операция отменена");
                return;
            }
        }

        string encryptedPath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.bin");
        string decryptedPath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.tmp");

        try{
            using HttpRequestMessage request = CreateRequest(HttpMethod.Get, $"api/files/{id}");
            using HttpResponseMessage response = await Http.SendAsync(request);

            if (!response.IsSuccessStatusCode){
                string error = await response.Content.ReadAsStringAsync();
                Console.WriteLine($"Ошибка скачивания: {GetErrorMessage(error)}");
                return;
            }

            Console.WriteLine("Скачивание файла...");

            await using (FileStream stream = File.Create(encryptedPath)){
                await response.Content.CopyToAsync(stream);
            }

            Console.WriteLine("Расшифрование файла...");

            await FileCryptoService.DecryptFileAsync(encryptedPath, decryptedPath, cipher, key);
            File.Move(decryptedPath, outputPath, true);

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
        using HttpResponseMessage response = await Http.SendAsync(request);

        string result = await response.Content.ReadAsStringAsync();

        if (!response.IsSuccessStatusCode){
            Console.WriteLine($"Ошибка удаления: {GetErrorMessage(result)}");
            return;
        }

        Console.WriteLine("Файл успешно удалён");
    }

    private static async Task LogoutAsync(){
        using HttpRequestMessage request = CreateRequest(HttpMethod.Post, "api/auth/logout");
        using HttpResponseMessage response = await Http.SendAsync(request);

        if (!response.IsSuccessStatusCode){
            string result = await response.Content.ReadAsStringAsync();
            Console.WriteLine($"Ошибка выхода: {GetErrorMessage(result)}");
            return;
        }

        token = string.Empty;
        login = string.Empty;

        Console.WriteLine("Вы вышли из аккаунта");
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

    private static string ReadValue(string message){
        Console.Write(message);
        return Console.ReadLine()?.Trim() ?? string.Empty;
    }

    private static string ReadPassword(string message){
        Console.Write(message);
        string password = string.Empty;

        while (true){
            ConsoleKeyInfo key = Console.ReadKey(true);

            if (key.Key == ConsoleKey.Enter){
                Console.WriteLine();
                return password;
            }

            if (key.Key == ConsoleKey.Backspace){
                if (password.Length > 0){
                    password = password[..^1];
                    Console.Write("\b \b");
                }

                continue;
            }

            if (!char.IsControl(key.KeyChar)){
                password += key.KeyChar;
                Console.Write("*");
            }
        }
    }

    private static string GetErrorMessage(string response){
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