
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

    public async Task<StoredFile?> SaveAsync(Guid userId, Guid id, string fileName, Stream content){
        string userDirectory = GetUserDirectory(userId);
        string storagePath = GetStoragePath(userId, id);
        string metadataPath = Path.Combine(userDirectory, id + ".json");
        string temporaryPath = Path.Combine(userDirectory, Guid.NewGuid() + ".tmp");
        bool created = false;

        await _semaphore.WaitAsync();
        try{
            Directory.CreateDirectory(userDirectory);
            if (File.Exists(metadataPath) || File.Exists(storagePath)){
                StoredFile? existing = await FindAsync(userId, id);
                if (existing == null || existing.FileName != Path.GetFileName(fileName))
                    return null;

                await using FileStream saved = File.OpenRead(storagePath);
                if (!await SameContentAsync(saved, content))
                    return null;

                return existing;
            }

            await using (FileStream fileStream = new(storagePath, FileMode.CreateNew, FileAccess.Write, FileShare.None)){
                created = true;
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

            await File.WriteAllTextAsync(temporaryPath, JsonSerializer.Serialize(file));
            File.Move(temporaryPath, metadataPath);
            return file;
        }
        catch{
            if (created){
                File.Delete(storagePath);
                File.Delete(temporaryPath);
            }
            throw;
        }
        finally{
            _semaphore.Release();
        }
    }

    private static async Task<bool> SameContentAsync(Stream saved, Stream content){
        byte[] left = new byte[65536];
        byte[] right = new byte[65536];

        while (true){
            int count = await saved.ReadAsync(left);
            if (count == 0)
                return await content.ReadAsync(right) == 0;

            int read = await content.ReadAtLeastAsync(right.AsMemory(0, count), count, throwOnEndOfStream: false);
            if (read != count || !left.AsSpan(0, count).SequenceEqual(right.AsSpan(0, read)))
                return false;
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
                if (!Guid.TryParseExact(Path.GetFileNameWithoutExtension(metadataPath), "D", out Guid id))
                    continue;

                StoredFile? file = await FindAsync(userId, id);
                if (file != null)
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
            return await FindAsync(userId, fileId);
        }
        finally{
            _semaphore.Release();
        }
    }

    private async Task<StoredFile?> FindAsync(Guid userId, Guid fileId){
        string metadataPath = Path.Combine(GetUserDirectory(userId), fileId + ".json");
        if (!File.Exists(metadataPath))
            return null;

        StoredFile? file = await ReadMetadataAsync(metadataPath);
        if (file == null || file.UserId != userId || file.Id != fileId)
            return null;

        FileInfo storage = new(GetStoragePath(userId, fileId));
        if (!storage.Exists)
            return null;

        file.StoragePath = storage.FullName;
        file.Size = storage.Length;
        return file;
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
