
using System.Text.Json;
using Server.Models;

namespace Server.Data;

public class FileRepository{
    private readonly string _rootPath;
    private readonly SemaphoreSlim _semaphore = new(1, 1);

    public FileRepository(IWebHostEnvironment environment){
        _rootPath = Path.GetFullPath(Path.Combine(environment.ContentRootPath, "App_Data", "Files"));
        Directory.CreateDirectory(_rootPath);
    }

    public async Task<StoredFile> SaveAsync(Guid userId, string fileName, Stream content){
        await _semaphore.WaitAsync();

        string? storagePath = null;
        string? metadataPath = null;

        try{
            string userDirectory = GetUserDirectory(userId);
            Directory.CreateDirectory(userDirectory);

            Guid id = Guid.NewGuid();
            storagePath = GetStoragePath(userId, id);
            metadataPath = Path.Combine(userDirectory, id + ".json");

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
            if (storagePath != null && File.Exists(storagePath)){
                File.Delete(storagePath);
            }

            if (metadataPath != null && File.Exists(metadataPath)){
                File.Delete(metadataPath);
            }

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
                StoredFile? file = await ReadMetadataAsync(metadataPath);

                if (file == null || file.UserId != userId){
                    continue;
                }

                string metadataId = Path.GetFileNameWithoutExtension(metadataPath);

                if (!Guid.TryParse(metadataId, out Guid parsedId) || parsedId != file.Id){
                    continue;
                }

                string storagePath = GetStoragePath(userId, file.Id);

                if (!File.Exists(storagePath)){
                    continue;
                }

                file.StoragePath = storagePath;
                files.Add(file);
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

            StoredFile? file = await ReadMetadataAsync(metadataPath);

            if (file == null || file.UserId != userId || file.Id != fileId){
                return null;
            }

            string storagePath = GetStoragePath(userId, fileId);

            if (!File.Exists(storagePath)){
                return null;
            }

            file.StoragePath = storagePath;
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

            StoredFile? file = await ReadMetadataAsync(metadataPath);

            if (file == null || file.UserId != userId || file.Id != fileId){
                return false;
            }

            string storagePath = GetStoragePath(userId, fileId);

            if (File.Exists(storagePath)){
                File.Delete(storagePath);
            }

            File.Delete(metadataPath);

            return true;
        }
        finally{
            _semaphore.Release();
        }
    }

    private async Task<StoredFile?> ReadMetadataAsync(string metadataPath){
        try{
            string json = await File.ReadAllTextAsync(metadataPath);
            return JsonSerializer.Deserialize<StoredFile>(json);
        }
        catch (JsonException){
            return null;
        }
    }

    private string GetUserDirectory(Guid userId){
        return Path.Combine(_rootPath, userId.ToString("N"));
    }

    private string GetStoragePath(Guid userId, Guid fileId){
        return Path.Combine(GetUserDirectory(userId), fileId + ".bin");
    }
}
