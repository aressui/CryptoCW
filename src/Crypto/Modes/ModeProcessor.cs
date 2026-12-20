using Crypto.Abstractions;
using Crypto.Padding;

namespace Crypto.Modes;

public static class ModeProcessor{
    private const int BlockSize = 16;

    public static byte[] Encrypt(byte[] plaintext, ISymmetricCipher cipher, byte[] key, EncryptionMode mode, PaddingMode paddingMode, byte[]? iv = null, ulong? randomDeltaStep = null){
        ValidateInputs(plaintext, cipher, key, mode, paddingMode, iv);
        using var prepared = cipher.Prepare(key);

        byte[] data = plaintext;

        if (NeedsPadding(mode))
            data = PaddingService.AddPadding(plaintext, BlockSize, paddingMode);

        return mode switch{
            EncryptionMode.ECB => ProcessECB(data, prepared, true),
            EncryptionMode.CBC => ProcessCBC(data, prepared, iv!, true),
            EncryptionMode.PCBC => ProcessPCBC(data, prepared, iv!, true),
            EncryptionMode.CFB => ProcessCFB(data, prepared, iv!, true),
            EncryptionMode.OFB => ProcessOFB(data, prepared, iv!),
            EncryptionMode.CTR => ProcessCTR(data, prepared, iv!),
            EncryptionMode.RandomDelta => ProcessRandomDelta(data, prepared, iv!, randomDeltaStep),
            _ => throw new ArgumentException("Неизвестный режим шифрования", nameof(mode))
        };
    }

    public static byte[] Decrypt(byte[] ciphertext, ISymmetricCipher cipher, byte[] key, EncryptionMode mode, PaddingMode paddingMode, byte[]? iv = null, int? originalLength = null, ulong? randomDeltaStep = null){
        ValidateInputs(ciphertext, cipher, key, mode, paddingMode, iv);

        if (NeedsPadding(mode) && ciphertext.Length % BlockSize != 0)
            throw new ArgumentException("Размер зашифрованных данных должен быть кратен размеру блока", nameof(ciphertext));

        using var prepared = cipher.Prepare(key);
        byte[] result = mode switch{
            EncryptionMode.ECB => ProcessECB(ciphertext, prepared, false),
            EncryptionMode.CBC => ProcessCBC(ciphertext, prepared, iv!, false),
            EncryptionMode.PCBC => ProcessPCBC(ciphertext, prepared, iv!, false),
            EncryptionMode.CFB => ProcessCFB(ciphertext, prepared, iv!, false),
            EncryptionMode.OFB => ProcessOFB(ciphertext, prepared, iv!),
            EncryptionMode.CTR => ProcessCTR(ciphertext, prepared, iv!),
            EncryptionMode.RandomDelta => ProcessRandomDelta(ciphertext, prepared, iv!, randomDeltaStep),
            _ => throw new ArgumentException("Неизвестный режим шифрования", nameof(mode))
        };

        if (NeedsPadding(mode))
            result = PaddingService.RemovePadding(result, BlockSize, paddingMode, originalLength);

        return result;
    }

    private static byte[] ProcessECB(byte[] data, PreparedCipher cipher, bool encrypting){
        byte[] result = new byte[data.Length];

        for (int offset = 0; offset < data.Length; offset += BlockSize){
            byte[] block = GetBlock(data, offset);
            byte[] processed = encrypting ? cipher.EncryptBlock(block) : cipher.DecryptBlock(block);

            SetBlock(result, offset, processed);
        }

        return result;
    }

    private static byte[] ProcessCBC(byte[] data, PreparedCipher cipher, byte[] iv, bool encrypting){
        byte[] result = new byte[data.Length];
        byte[] previousBlock = (byte[])iv.Clone();

        for (int offset = 0; offset < data.Length; offset += BlockSize){
            byte[] block = GetBlock(data, offset);

            if (encrypting){
                byte[] encrypted = cipher.EncryptBlock(Xor(block, previousBlock));
                SetBlock(result, offset, encrypted);
                previousBlock = encrypted;
            }
            else{
                byte[] decrypted = cipher.DecryptBlock(block);
                byte[] plain = Xor(decrypted, previousBlock);
                SetBlock(result, offset, plain);
                previousBlock = block;
            }
        }

        return result;
    }

    private static byte[] ProcessPCBC(byte[] data, PreparedCipher cipher, byte[] iv, bool encrypting){
        byte[] result = new byte[data.Length];
        byte[] previousPlainBlock = new byte[BlockSize];
        byte[] previousEncryptedBlock = (byte[])iv.Clone();

        for (int offset = 0; offset < data.Length; offset += BlockSize){
            byte[] block = GetBlock(data, offset);

            if (encrypting){
                byte[] mixed = Xor(Xor(block, previousPlainBlock), previousEncryptedBlock);
                byte[] encrypted = cipher.EncryptBlock(mixed);

                SetBlock(result, offset, encrypted);

                previousPlainBlock = block;
                previousEncryptedBlock = encrypted;
            }
            else{
                byte[] decrypted = cipher.DecryptBlock(block);
                byte[] plain = Xor(Xor(decrypted, previousPlainBlock), previousEncryptedBlock);

                SetBlock(result, offset, plain);

                previousPlainBlock = plain;
                previousEncryptedBlock = block;
            }
        }

        return result;
    }

    private static byte[] ProcessCFB(byte[] data, PreparedCipher cipher, byte[] iv, bool encrypting){
        byte[] result = new byte[data.Length];
        byte[] previousBlock = (byte[])iv.Clone();

        for (int offset = 0; offset < data.Length; offset += BlockSize){
            byte[] gamma = cipher.EncryptBlock(previousBlock);
            byte[] block = GetBlock(data, offset);
            byte[] processed = Xor(block, gamma);

            SetBlock(result, offset, processed);

            if (processed.Length == BlockSize)
                previousBlock = encrypting ? processed : block;
        }

        return result;
    }

    private static byte[] ProcessOFB(byte[] data, PreparedCipher cipher, byte[] iv){
        byte[] result = new byte[data.Length];
        byte[] previousBlock = (byte[])iv.Clone();

        for (int offset = 0; offset < data.Length; offset += BlockSize){
            previousBlock = cipher.EncryptBlock(previousBlock);

            byte[] block = GetBlock(data, offset);
            SetBlock(result, offset, Xor(block, previousBlock));
        }

        return result;
    }

    private static byte[] ProcessCTR(byte[] data, PreparedCipher cipher, byte[] iv){
        byte[] result = new byte[data.Length];

        for (int offset = 0, blockIndex = 0; offset < data.Length; offset += BlockSize, blockIndex++){
            byte[] counter = CounterAt(iv, (ulong)blockIndex);
            byte[] gamma = cipher.EncryptBlock(counter);
            byte[] block = GetBlock(data, offset);

            SetBlock(result, offset, Xor(block, gamma));
        }

        return result;
    }

    private static byte[] ProcessRandomDelta(byte[] data, PreparedCipher cipher, byte[] iv, ulong? randomDeltaStep){
        byte[] result = new byte[data.Length];
        int half = BlockSize / 2;

        ulong randomDeltaStart = ReadBigEndian(iv, 0, half);
        ulong step = randomDeltaStep ?? ReadBigEndian(iv, half, half);

        for (int offset = 0, blockIndex = 0; offset < data.Length; offset += BlockSize, blockIndex++){
            byte[] deltaBlock = RandomDeltaBlockAt(iv, randomDeltaStart, step, (ulong)blockIndex);
            byte[] gamma = cipher.EncryptBlock(deltaBlock);
            byte[] block = GetBlock(data, offset);

            SetBlock(result, offset, Xor(block, gamma));
        }

        return result;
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

    private static byte[] RandomDeltaBlockAt(byte[] iv, ulong start, ulong step, ulong index){
        int half = BlockSize / 2;
        ulong current = unchecked(start + index * step);

        byte[] block = new byte[BlockSize];

        for (int i = 0; i < half; i++)
            block[half - 1 - i] = (byte)(current >> (8 * i));

        Array.Copy(iv, half, block, half, BlockSize - half);

        return block;
    }

    private static ulong ReadBigEndian(byte[] data, int offset, int count){
        ulong value = 0;

        for (int i = 0; i < count; i++)
            value = (value << 8) | data[offset + i];

        return value;
    }

    private static byte[] GetBlock(byte[] data, int offset){
        int length = Math.Min(BlockSize, data.Length - offset);
        byte[] block = new byte[length];

        Array.Copy(data, offset, block, 0, length);

        return block;
    }

    private static void SetBlock(byte[] data, int offset, byte[] block){
        Array.Copy(block, 0, data, offset, block.Length);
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

    private static void ValidateInputs(byte[] data, ISymmetricCipher cipher, byte[] key, EncryptionMode mode, PaddingMode paddingMode, byte[]? iv){
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(cipher);
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length == 0)
            throw new ArgumentException("Ключ не должен быть пустым", nameof(key));

        if (!Enum.IsDefined(mode))
            throw new ArgumentException("Неизвестный режим шифрования", nameof(mode));

        if (!Enum.IsDefined(paddingMode))
            throw new ArgumentException("Неизвестный режим набивки", nameof(paddingMode));

        if (mode != EncryptionMode.ECB && (iv == null || iv.Length != BlockSize))
            throw new ArgumentException("Размер IV должен быть равен 16 байтам", nameof(iv));
    }
}