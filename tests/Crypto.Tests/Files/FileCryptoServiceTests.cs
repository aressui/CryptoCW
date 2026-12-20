using System.Security.Cryptography;
using Crypto.Files;
using Crypto.Abstractions;
using Crypto.Modes;
using Crypto.Padding;
using Crypto.RC6;
using Crypto.Serpent;
using PaddingMode = Crypto.Padding.PaddingMode;

namespace Crypto.Tests.Files;

public class FileCryptoServiceTests{
    [Fact]
    public async Task AllAlgorithmsAndModesShouldEncryptAndDecryptFiles(){
        ISymmetricCipher[] ciphers = {
            new RC6Cipher(),
            new SerpentCipher()
        };

        byte[] key = RandomNumberGenerator.GetBytes(16);
        EncryptionMode[] modes = Enum.GetValues<EncryptionMode>();
        PaddingMode[] paddingModes = Enum.GetValues<PaddingMode>();

        int[] fileSizes = { 0, 1, 15, 16, 17, 37, 65535, 65536, 65537, 150000 };

        string directory = CreateTestDirectory();

        try{
            foreach (var cipher in ciphers){
                foreach (EncryptionMode mode in modes){
                    foreach (PaddingMode paddingMode in paddingModes){
                        foreach (int fileSize in fileSizes){
                            byte[] original = RandomNumberGenerator.GetBytes(fileSize);
                            if (fileSize >= 15 && fileSize != 37 && fileSize != 150000)
                                Array.Clear(original, fileSize - 12, 12);

                            string inputPath = Path.Combine(directory, "input.bin");
                            string encryptedPath = Path.Combine(directory, "encrypted.bin");
                            string decryptedPath = Path.Combine(directory, "decrypted.bin");

                            await File.WriteAllBytesAsync(inputPath, original);

                            await FileCryptoService.EncryptFileAsync(inputPath, encryptedPath, cipher, key, mode, paddingMode);
                            await FileCryptoService.DecryptFileAsync(encryptedPath, decryptedPath, cipher, key);

                            byte[] decrypted = await File.ReadAllBytesAsync(decryptedPath);

                            Assert.Equal(original, decrypted);
                        }
                    }
                }
            }
        }
        finally{
            Directory.Delete(directory, true);
        }
    }

    [Fact]
    public async Task DecryptionShouldFailWithWrongKey(){
        string directory = CreateTestDirectory();

        try{
            string inputPath = Path.Combine(directory, "input.bin");
            string encryptedPath = Path.Combine(directory, "encrypted.bin");
            string decryptedPath = Path.Combine(directory, "decrypted.bin");

            byte[] original = RandomNumberGenerator.GetBytes(1000);
            byte[] key = RandomNumberGenerator.GetBytes(16);
            byte[] wrongKey = RandomNumberGenerator.GetBytes(16);

            await File.WriteAllBytesAsync(inputPath, original);

            await FileCryptoService.EncryptFileAsync(inputPath, encryptedPath, new RC6Cipher(), key, EncryptionMode.CBC, PaddingMode.PKCS7);

            await Assert.ThrowsAsync<CryptographicException>(() => FileCryptoService.DecryptFileAsync(encryptedPath, decryptedPath, new RC6Cipher(), wrongKey));

            Assert.False(File.Exists(decryptedPath));
        }
        finally{
            Directory.Delete(directory, true);
        }
    }

    [Fact]
    public async Task DecryptionShouldFailWhenFileIsModified(){
        string directory = CreateTestDirectory();

        try{
            string inputPath = Path.Combine(directory, "input.bin");
            string encryptedPath = Path.Combine(directory, "encrypted.bin");
            string decryptedPath = Path.Combine(directory, "decrypted.bin");

            byte[] original = RandomNumberGenerator.GetBytes(1000);
            byte[] key = RandomNumberGenerator.GetBytes(16);

            await File.WriteAllBytesAsync(inputPath, original);

            await FileCryptoService.EncryptFileAsync(inputPath, encryptedPath, new RC6Cipher(), key, EncryptionMode.CTR, PaddingMode.PKCS7);

            byte[] encrypted = await File.ReadAllBytesAsync(encryptedPath);
            encrypted[40] ^= 1;

            await File.WriteAllBytesAsync(encryptedPath, encrypted);

            await Assert.ThrowsAsync<CryptographicException>(() => FileCryptoService.DecryptFileAsync(encryptedPath, decryptedPath, new RC6Cipher(), key));

            Assert.False(File.Exists(decryptedPath));
        }
        finally{
            Directory.Delete(directory, true);
        }
    }

    [Fact]
    public async Task DecryptionShouldFailWithInvalidHeader(){
        string directory = CreateTestDirectory();

        try{
            string inputPath = Path.Combine(directory, "input.bin");
            string encryptedPath = Path.Combine(directory, "encrypted.bin");
            string decryptedPath = Path.Combine(directory, "decrypted.bin");

            byte[] original = RandomNumberGenerator.GetBytes(1000);
            byte[] key = RandomNumberGenerator.GetBytes(16);

            await File.WriteAllBytesAsync(inputPath, original);

            await FileCryptoService.EncryptFileAsync(inputPath, encryptedPath, new RC6Cipher(), key, EncryptionMode.CTR, PaddingMode.PKCS7);

            byte[] encrypted = await File.ReadAllBytesAsync(encryptedPath);
            encrypted[0] ^= 1;

            await File.WriteAllBytesAsync(encryptedPath, encrypted);

            await Assert.ThrowsAsync<CryptographicException>(() => FileCryptoService.DecryptFileAsync(encryptedPath, decryptedPath, new RC6Cipher(), key));

            Assert.False(File.Exists(decryptedPath));
        }
        finally{
            Directory.Delete(directory, true);
        }
    }

    private static string CreateTestDirectory(){
        string directory = Path.Combine(Path.GetTempPath(), "CryptoCW_" + Guid.NewGuid());
        Directory.CreateDirectory(directory);
        return directory;
    }
}
