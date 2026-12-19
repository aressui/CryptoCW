using System.Text.Json;
using Server.Models;

namespace Server.Data;

public class UserRepository{
    private readonly string _filePath;
    private readonly SemaphoreSlim _semaphore = new(1, 1);
    private readonly JsonSerializerOptions _jsonOptions = new(){
        WriteIndented = true
    };

    public UserRepository(IWebHostEnvironment environment){
        string directory = Path.Combine(environment.ContentRootPath, "App_Data");
        Directory.CreateDirectory(directory);

        _filePath = Path.Combine(directory, "users.json");
    }

    public async Task<User?> FindByLoginAsync(string login){
        await _semaphore.WaitAsync();

        try{
            List<User> users = await ReadUsersAsync();
            return users.FirstOrDefault(user => string.Equals(user.Login, login, StringComparison.OrdinalIgnoreCase));
        }
        finally{
            _semaphore.Release();
        }
    }

    public async Task<User?> FindByIdAsync(Guid id){
        await _semaphore.WaitAsync();

        try{
            List<User> users = await ReadUsersAsync();
            return users.FirstOrDefault(user => user.Id == id);
        }
        finally{
            _semaphore.Release();
        }
    }

    public async Task<bool> CreateAsync(User user){
        await _semaphore.WaitAsync();

        try{
            List<User> users = await ReadUsersAsync();

            if (users.Any(existingUser => string.Equals(existingUser.Login, user.Login, StringComparison.OrdinalIgnoreCase))){
                return false;
            }

            users.Add(user);
            await SaveUsersAsync(users);

            return true;
        }
        finally{
            _semaphore.Release();
        }
    }

    private async Task<List<User>> ReadUsersAsync(){
        if (!File.Exists(_filePath)){
            return new List<User>();
        }

        await using FileStream stream = new(_filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        return await JsonSerializer.DeserializeAsync<List<User>>(stream, _jsonOptions) ?? new List<User>();
    }

    private async Task SaveUsersAsync(List<User> users){
        string temporaryPath = _filePath + ".tmp";

        await using (FileStream stream = new(temporaryPath, FileMode.Create, FileAccess.Write, FileShare.None)){
            await JsonSerializer.SerializeAsync(stream, users, _jsonOptions);
        }

        File.Move(temporaryPath, _filePath, true);
    }
}
