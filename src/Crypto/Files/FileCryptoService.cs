using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Crypto.Abstractions;
using Crypto.Modes;
using Crypto.Padding;
using PaddingMode = Crypto.Padding.PaddingMode;

namespace Crypto.Files;

public static class FileCryptoService{
    private static readonly byte[] Magic = Encoding.ASCII.GetBytes("CRYP");
    private const byte Version = 2;
    private const int HeaderSize = 25;
    private const int MacSize = 32;
    private const int BlockSize = 16;
    private const int BufferSize = 64 * 1024;

    public static async Task EncryptFileAsync(string inputPath, string outputPath, ISymmetricCipher cipher, byte[] key, EncryptionMode mode, PaddingMode paddingMode, CancellationToken cancellationToken = default){
        ValidateInputs(inputPath, outputPath, cipher, key, mode, paddingMode);

        await using FileStream input = new(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read, BufferSize, true);
        await using FileStream output = new(outputPath, FileMode.Create, FileAccess.Write, FileShare.None, BufferSize, true);

        long originalLength = input.Length;
        byte[]? iv = mode == EncryptionMode.ECB ? null : RandomNumberGenerator.GetBytes(BlockSize);

        long ciphertextLength = CalculateCiphertextLength(originalLength, mode, paddingMode);
        byte[] header = CreateHeader(cipher.AlgorithmId, mode, paddingMode, iv?.Length ?? 0, originalLength, ciphertextLength);

        byte[] macKey = GenerateMacKey(key);

        using IncrementalHash hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKey);

        CryptographicOperations.ZeroMemory(macKey);

        await output.WriteAsync(header, cancellationToken);
        hmac.AppendData(header);

        if (iv != null){
            await output.WriteAsync(iv, cancellationToken);
            hmac.AppendData(iv);
        }

        using var prepared = cipher.Prepare(key);
        byte[] previousBlock = iv == null ? new byte[BlockSize] : (byte[])iv.Clone();
        byte[] previousPlainBlock = new byte[BlockSize];
        ulong blockIndex = 0;

        if (NeedsPadding(mode)){
            while (input.Length - input.Position > BufferSize){
                byte[] buffer = new byte[BufferSize];
                await input.ReadExactlyAsync(buffer, cancellationToken);

                byte[] encrypted = ProcessBlockMode(buffer, prepared, mode, true, ref previousBlock, ref previousPlainBlock);

                await WriteAndHashAsync(output, hmac, encrypted, cancellationToken);
                blockIndex += (ulong)(buffer.Length / BlockSize);
            }

            int remaining = (int)(input.Length - input.Position);
            byte[] lastBuffer = new byte[remaining];

            if (remaining > 0)
                await input.ReadExactlyAsync(lastBuffer, cancellationToken);

            byte[] padded = PaddingService.AddPadding(lastBuffer, BlockSize, paddingMode);
            byte[] encryptedLast = ProcessBlockMode(padded, prepared, mode, true, ref previousBlock, ref previousPlainBlock);

            await WriteAndHashAsync(output, hmac, encryptedLast, cancellationToken);
        }
        else{
            while (input.Position < input.Length){
                int count = (int)Math.Min(BufferSize, input.Length - input.Position);
                byte[] buffer = new byte[count];

                await input.ReadExactlyAsync(buffer, cancellationToken);

                byte[] encrypted = ProcessStreamMode(buffer, prepared, mode, true, iv, ref previousBlock, ref blockIndex);

                await WriteAndHashAsync(output, hmac, encrypted, cancellationToken);
            }
        }

        byte[] mac = hmac.GetHashAndReset();
        await output.WriteAsync(mac, cancellationToken);
    }

    public static async Task DecryptFileAsync(string inputPath, string outputPath, ISymmetricCipher cipher, byte[] key, CancellationToken cancellationToken = default){
        ArgumentException.ThrowIfNullOrWhiteSpace(inputPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        ArgumentNullException.ThrowIfNull(cipher);
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length == 0)
            throw new ArgumentException("Ключ не должен быть пустым", nameof(key));

        await using FileStream input = new(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read, BufferSize, true);

        if (input.Length < HeaderSize + MacSize)
            throw new ArgumentException("Файл имеет неправильный формат");

        await VerifyFileAsync(input, key, cancellationToken);

        input.Position = 0;

        byte[] header = new byte[HeaderSize];
        await input.ReadExactlyAsync(header, cancellationToken);

        if (!header.AsSpan(0, Magic.Length).SequenceEqual(Magic))
            throw new ArgumentException("Неизвестный формат файла");

        if (header[4] != Version)
            throw new ArgumentException("Неподдерживаемая версия файла");

        EncryptionMode mode = (EncryptionMode)header[5];
        PaddingMode paddingMode = (PaddingMode)header[6];
        int ivLength = header[7];
        byte algorithmId = header[8];

        if (algorithmId != cipher.AlgorithmId)
            throw new CryptographicException("Выбран неправильный алгоритм шифрования");

        if (!Enum.IsDefined(mode))
            throw new ArgumentException("Неизвестный режим шифрования");

        if (!Enum.IsDefined(paddingMode))
            throw new ArgumentException("Неизвестный режим набивки");

        long originalLength = BinaryPrimitives.ReadInt64LittleEndian(header.AsSpan(9, 8));
        long ciphertextLength = BinaryPrimitives.ReadInt64LittleEndian(header.AsSpan(17, 8));

        if (originalLength < 0 || ciphertextLength < 0)
            throw new ArgumentException("Некорректный размер файла");

        int expectedIvLength = mode == EncryptionMode.ECB ? 0 : BlockSize;

        if (ivLength != expectedIvLength)
            throw new ArgumentException("Некорректный размер IV");

        if (CalculateCiphertextLength(originalLength, mode, paddingMode) != ciphertextLength)
            throw new ArgumentException("Некорректный размер зашифрованных данных");

        if (input.Length != HeaderSize + (long)ivLength + ciphertextLength + MacSize)
            throw new ArgumentException("Некорректная структура файла");

        byte[]? iv = null;

        if (ivLength > 0){
            iv = new byte[ivLength];
            await input.ReadExactlyAsync(iv, cancellationToken);
        }

        await using FileStream output = new(outputPath, FileMode.Create, FileAccess.Write, FileShare.None, BufferSize, true);

        using var prepared = cipher.Prepare(key);
        byte[] previousBlock = iv == null ? new byte[BlockSize] : (byte[])iv.Clone();
        byte[] previousPlainBlock = new byte[BlockSize];
        ulong blockIndex = 0;
        long remainingCiphertext = ciphertextLength;
        long writtenLength = 0;

        if (NeedsPadding(mode)){
            if (ciphertextLength == 0){
                if (originalLength != 0 || paddingMode != PaddingMode.Zeros)
                    throw new ArgumentException("Некорректный размер зашифрованных данных");

                return;
            }

            while (remainingCiphertext > BufferSize){
                byte[] buffer = new byte[BufferSize];
                await input.ReadExactlyAsync(buffer, cancellationToken);

                byte[] decrypted = ProcessBlockMode(buffer, prepared, mode, false, ref previousBlock, ref previousPlainBlock);

                await output.WriteAsync(decrypted, cancellationToken);

                writtenLength += decrypted.Length;
                remainingCiphertext -= buffer.Length;
            }

            int lastLength = (int)remainingCiphertext;
            byte[] lastBuffer = new byte[lastLength];

            await input.ReadExactlyAsync(lastBuffer, cancellationToken);

            byte[] decryptedLast = ProcessBlockMode(lastBuffer, prepared, mode, false, ref previousBlock, ref previousPlainBlock);

            if (paddingMode == PaddingMode.Zeros){
                long bytesToWrite = originalLength - writtenLength;

                if (bytesToWrite < 0 || bytesToWrite > decryptedLast.Length)
                    throw new ArgumentException("Некорректный исходный размер файла");

                await output.WriteAsync(decryptedLast.AsMemory(0, (int)bytesToWrite), cancellationToken);
            }
            else{
                byte[] unpadded = PaddingService.RemovePadding(decryptedLast, BlockSize, paddingMode);
                await output.WriteAsync(unpadded, cancellationToken);
            }
        }
        else{
            while (remainingCiphertext > 0){
                int count = (int)Math.Min(BufferSize, remainingCiphertext);
                byte[] buffer = new byte[count];

                await input.ReadExactlyAsync(buffer, cancellationToken);

                byte[] decrypted = ProcessStreamMode(buffer, prepared, mode, false, iv, ref previousBlock, ref blockIndex);

                await output.WriteAsync(decrypted, cancellationToken);
                remainingCiphertext -= count;
            }
        }

        if (output.Length != originalLength)
            throw new ArgumentException("Размер расшифрованного файла не совпадает с исходным");
    }

    private static async Task VerifyFileAsync(FileStream input, byte[] key, CancellationToken cancellationToken){
        input.Position = 0;

        long dataLength = input.Length - MacSize;
        byte[] macKey = GenerateMacKey(key);

        using IncrementalHash hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKey);

        CryptographicOperations.ZeroMemory(macKey);

        byte[] buffer = new byte[BufferSize];
        long remaining = dataLength;

        while (remaining > 0){
            int count = (int)Math.Min(buffer.Length, remaining);

            await input.ReadExactlyAsync(buffer.AsMemory(0, count), cancellationToken);
            hmac.AppendData(buffer, 0, count);

            remaining -= count;
        }

        byte[] expectedMac = hmac.GetHashAndReset();
        byte[] actualMac = new byte[MacSize];

        await input.ReadExactlyAsync(actualMac, cancellationToken);

        if (!CryptographicOperations.FixedTimeEquals(expectedMac, actualMac))
            throw new CryptographicException("Проверка целостности файла не пройдена");
    }

    private static async Task WriteAndHashAsync(FileStream output, IncrementalHash hmac, byte[] data, CancellationToken cancellationToken){
        await output.WriteAsync(data, cancellationToken);
        hmac.AppendData(data);
    }

    private static byte[] ProcessBlockMode(byte[] data, PreparedCipher cipher, EncryptionMode mode, bool encrypting, ref byte[] previousBlock, ref byte[] previousPlainBlock){
        byte[] result = new byte[data.Length];

        for (int offset = 0; offset < data.Length; offset += BlockSize){
            byte[] block = data.AsSpan(offset, BlockSize).ToArray();
            byte[] processed;

            if (mode == EncryptionMode.ECB){
                processed = encrypting ? cipher.EncryptBlock(block) : cipher.DecryptBlock(block);
            }
            else if (mode == EncryptionMode.CBC){
                if (encrypting){
                    processed = cipher.EncryptBlock(Xor(block, previousBlock));
                    previousBlock = processed;
                }
                else{
                    processed = Xor(cipher.DecryptBlock(block), previousBlock);
                    previousBlock = block;
                }
            }
            else{
                if (encrypting){
                    byte[] mixed = Xor(Xor(block, previousPlainBlock), previousBlock);
                    processed = cipher.EncryptBlock(mixed);

                    previousPlainBlock = block;
                    previousBlock = processed;
                }
                else{
                    processed = Xor(Xor(cipher.DecryptBlock(block), previousPlainBlock), previousBlock);

                    previousPlainBlock = processed;
                    previousBlock = block;
                }
            }

            processed.CopyTo(result, offset);
        }

        return result;
    }

    private static byte[] ProcessStreamMode(byte[] data, PreparedCipher cipher, EncryptionMode mode, bool encrypting, byte[]? iv, ref byte[] previousBlock, ref ulong blockIndex){
        byte[] result = new byte[data.Length];

        for (int offset = 0; offset < data.Length; offset += BlockSize){
            int length = Math.Min(BlockSize, data.Length - offset);
            byte[] block = data.AsSpan(offset, length).ToArray();
            byte[] gamma;

            if (mode == EncryptionMode.CFB){
                gamma = cipher.EncryptBlock(previousBlock);
            }
            else if (mode == EncryptionMode.OFB){
                previousBlock = cipher.EncryptBlock(previousBlock);
                gamma = previousBlock;
            }
            else if (mode == EncryptionMode.CTR){
                gamma = cipher.EncryptBlock(CounterAt(iv!, blockIndex));
            }
            else{
                gamma = cipher.EncryptBlock(RandomDeltaBlockAt(iv!, blockIndex));
            }

            byte[] processed = Xor(block, gamma);
            processed.CopyTo(result, offset);

            if (mode == EncryptionMode.CFB && length == BlockSize)
                previousBlock = encrypting ? processed : block;

            blockIndex++;
        }

        return result;
    }

    private static byte[] CreateHeader(byte algorithmId, EncryptionMode mode, PaddingMode paddingMode, int ivLength, long originalLength, long ciphertextLength){
        byte[] header = new byte[HeaderSize];

        Array.Copy(Magic, header, Magic.Length);

        header[4] = Version;
        header[5] = (byte)mode;
        header[6] = (byte)paddingMode;
        header[7] = (byte)ivLength;
        header[8] = algorithmId;

        BinaryPrimitives.WriteInt64LittleEndian(header.AsSpan(9, 8), originalLength);
        BinaryPrimitives.WriteInt64LittleEndian(header.AsSpan(17, 8), ciphertextLength);

        return header;
    }

    private static long CalculateCiphertextLength(long originalLength, EncryptionMode mode, PaddingMode paddingMode){
        if (!NeedsPadding(mode))
            return originalLength;

        long remainder = originalLength % BlockSize;

        if (paddingMode == PaddingMode.Zeros)
            return remainder == 0 ? originalLength : originalLength + BlockSize - remainder;

        return originalLength + BlockSize - remainder;
    }

    private static byte[] GenerateMacKey(byte[] key){
        byte[] context = Encoding.UTF8.GetBytes("CryptoCW file authentication key v1");
        return HMACSHA256.HashData(key, context);
    }

    private static byte[] CounterAt(byte[] iv, ulong index){
        byte[] counter = (byte[])iv.Clone();
        ulong carry = index;

        for (int i = counter.Length - 1; i >= 0 && carry != 0; i--){
            ulong sum = counter[i] + (carry & 0xFF);
            counter[i] = (byte)sum;
            carry = (carry >> 8) + (sum >> 8);
        }

        if (carry != 0)
            throw new ArgumentException("Переполнение счётчика CTR");

        return counter;
    }

    private static byte[] RandomDeltaBlockAt(byte[] iv, ulong index){
        int half = BlockSize / 2;
        ulong start = ReadBigEndian(iv, 0, half);
        ulong step = ReadBigEndian(iv, half, half);
        ulong current = unchecked(start + index * step);

        byte[] block = new byte[BlockSize];

        for (int i = 0; i < half; i++)
            block[half - 1 - i] = (byte)(current >> (8 * i));

        Array.Copy(iv, half, block, half, half);

        return block;
    }

    private static ulong ReadBigEndian(byte[] data, int offset, int count){
        ulong value = 0;

        for (int i = 0; i < count; i++)
            value = (value << 8) | data[offset + i];

        return value;
    }

    private static byte[] Xor(byte[] first, byte[] second){
        byte[] result = new byte[first.Length];

        for (int i = 0; i < first.Length; i++)
            result[i] = (byte)(first[i] ^ second[i]);

        return result;
    }

    private static bool NeedsPadding(EncryptionMode mode){
        return mode is EncryptionMode.ECB or EncryptionMode.CBC or EncryptionMode.PCBC;
    }

    private static void ValidateInputs(string inputPath, string outputPath, ISymmetricCipher cipher, byte[] key, EncryptionMode mode, PaddingMode paddingMode){
        ArgumentException.ThrowIfNullOrWhiteSpace(inputPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        ArgumentNullException.ThrowIfNull(cipher);
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length == 0)
            throw new ArgumentException("Ключ не должен быть пустым", nameof(key));

        if (!Enum.IsDefined(mode))
            throw new ArgumentException("Неизвестный режим шифрования", nameof(mode));

        if (!Enum.IsDefined(paddingMode))
            throw new ArgumentException("Неизвестный режим набивки", nameof(paddingMode));

        if (Path.GetFullPath(inputPath) == Path.GetFullPath(outputPath))
            throw new ArgumentException("Пути исходного и выходного файлов должны отличаться");
    }
}