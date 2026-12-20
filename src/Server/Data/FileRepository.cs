using System.Text.Json;
using Server.Models;

namespace Server.Data;

public class FileRepository{
    private readonly string _rootPath;
    private readonly SemaphoreSlim _semaphore = new(1, 1);

    public FileRepository(){
        _rootPath = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "App_Data", "Files"));
        Directory.CreateDirectory(_rootPath);
    }

    public async Task<StoredFile> SaveAsync(Guid userId, string fileName, Stream content){
        await _semaphore.WaitAsync();

        try{
            string userDirectory = GetUserDirectory(userId);
            Directory.CreateDirectory(userDirectory);

            Guid id = Guid.NewGuid();
            string storagePath = Path.Combine(userDirectory, id + ".bin");
            string metadataPath = Path.Combine(userDirectory, id + ".json");

            await using (FileStream fileStream = new(storagePath, FileMode.CreateNew, FileAccess.Write, FileShare.None)){
                await content.CopyToAsync(fileStream);
            }

            StoredFile file = new(){
                Id = id,
                UserId = userId,
                FileName = Path.GetFileName(fileName),
                StoragePath = storagePath,
                Size = new FileInfo(storagePath).Length,
                UploadedAt = DateTime.UtcNow
            };

            string json = JsonSerializer.Serialize(file);
            await File.WriteAllTextAsync(metadataPath, json);

            return file;
        }
        catch{
            throw;
        }
        finally{
            _semaphore.Release();
        }
    }

    public async Task<List<StoredFile>> GetAllAsync(Guid userId){
        await _semaphore.WaitAsync();

        try{
            string userDirectory = GetUserDirectory(userId);

            if (!Directory.Exists(userDirectory)){
                return new List<StoredFile>();
            }

            List<StoredFile> files = new();

            foreach (string metadataPath in Directory.GetFiles(userDirectory, "*.json")){
                string json = await File.ReadAllTextAsync(metadataPath);
                StoredFile? file = JsonSerializer.Deserialize<StoredFile>(json);

                if (file != null && file.UserId == userId && File.Exists(file.StoragePath)){
                    files.Add(file);
                }
            }

            return files.OrderByDescending(file => file.UploadedAt).ToList();
        }
        finally{
            _semaphore.Release();
        }
    }

    public async Task<StoredFile?> GetByIdAsync(Guid userId, Guid fileId){
        await _semaphore.WaitAsync();

        try{
            string metadataPath = Path.Combine(GetUserDirectory(userId), fileId + ".json");

            if (!File.Exists(metadataPath)){
                return null;
            }

            string json = await File.ReadAllTextAsync(metadataPath);
            StoredFile? file = JsonSerializer.Deserialize<StoredFile>(json);

            if (file == null || file.UserId != userId || !File.Exists(file.StoragePath)){
                return null;
            }

            return file;
        }
        finally{
            _semaphore.Release();
        }
    }

    public async Task<bool> DeleteAsync(Guid userId, Guid fileId){
        await _semaphore.WaitAsync();

        try{
            string userDirectory = GetUserDirectory(userId);
            string metadataPath = Path.Combine(userDirectory, fileId + ".json");

            if (!File.Exists(metadataPath)){
                return false;
            }

            string json = await File.ReadAllTextAsync(metadataPath);
            StoredFile? file = JsonSerializer.Deserialize<StoredFile>(json);

            if (file == null || file.UserId != userId){
                return false;
            }

            if (File.Exists(file.StoragePath)){
                File.Delete(file.StoragePath);
            }

            File.Delete(metadataPath);

            return true;
        }
        finally{
            _semaphore.Release();
        }
    }

    private string GetUserDirectory(Guid userId){
        return Path.Combine(_rootPath, userId.ToString("N"));
    }
}
