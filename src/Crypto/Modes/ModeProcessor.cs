using Crypto.Abstractions;
using Crypto.Padding;

namespace Crypto.Modes;

public static class ModeProcessor{
    private const int BlockSize = 16;

    public static byte[] Encrypt(byte[] plaintext, ISymmetricCipher cipher, byte[] key, EncryptionMode mode, PaddingMode paddingMode, byte[]? iv = null, ulong? randomDeltaStep = null){
        ValidateInputs(plaintext, cipher, key, mode, paddingMode, iv);

        byte[] data = plaintext;

        if (NeedsPadding(mode))
            data = PaddingService.AddPadding(plaintext, BlockSize, paddingMode);

        return mode switch{
            EncryptionMode.ECB => ProcessECB(data, cipher, key, true),
            EncryptionMode.CBC => ProcessCBC(data, cipher, key, iv!, true),
            EncryptionMode.PCBC => ProcessPCBC(data, cipher, key, iv!, true),
            EncryptionMode.CFB => ProcessCFB(data, cipher, key, iv!, true),
            EncryptionMode.OFB => ProcessOFB(data, cipher, key, iv!),
            EncryptionMode.CTR => ProcessCTR(data, cipher, key, iv!),
            EncryptionMode.RandomDelta => ProcessRandomDelta(data, cipher, key, iv!, randomDeltaStep),
            _ => throw new ArgumentException("Неизвестный режим шифрования", nameof(mode))
        };
    }

    public static byte[] Decrypt(byte[] ciphertext, ISymmetricCipher cipher, byte[] key, EncryptionMode mode, PaddingMode paddingMode, byte[]? iv = null, int? originalLength = null, ulong? randomDeltaStep = null){
        ValidateInputs(ciphertext, cipher, key, mode, paddingMode, iv);

        if (NeedsPadding(mode) && ciphertext.Length % BlockSize != 0)
            throw new ArgumentException("Размер зашифрованных данных должен быть кратен размеру блока", nameof(ciphertext));

        byte[] result = mode switch{
            EncryptionMode.ECB => ProcessECB(ciphertext, cipher, key, false),
            EncryptionMode.CBC => ProcessCBC(ciphertext, cipher, key, iv!, false),
            EncryptionMode.PCBC => ProcessPCBC(ciphertext, cipher, key, iv!, false),
            EncryptionMode.CFB => ProcessCFB(ciphertext, cipher, key, iv!, false),
            EncryptionMode.OFB => ProcessOFB(ciphertext, cipher, key, iv!),
            EncryptionMode.CTR => ProcessCTR(ciphertext, cipher, key, iv!),
            EncryptionMode.RandomDelta => ProcessRandomDelta(ciphertext, cipher, key, iv!, randomDeltaStep),
            _ => throw new ArgumentException("Неизвестный режим шифрования", nameof(mode))
        };

        if (NeedsPadding(mode))
            result = PaddingService.RemovePadding(result, BlockSize, paddingMode, originalLength);

        return result;
    }

    private static byte[] ProcessECB(byte[] data, ISymmetricCipher cipher, byte[] key, bool encrypting){
        byte[] result = new byte[data.Length];

        for (int offset = 0; offset < data.Length; offset += BlockSize){
            byte[] block = GetBlock(data, offset);
            byte[] processed = encrypting ? cipher.EncryptBlock(block, key) : cipher.DecryptBlock(block, key);

            SetBlock(result, offset, processed);
        }

        return result;
    }

    private static byte[] ProcessCBC(byte[] data, ISymmetricCipher cipher, byte[] key, byte[] iv, bool encrypting){
        byte[] result = new byte[data.Length];
        byte[] previousBlock = (byte[])iv.Clone();

        for (int offset = 0; offset < data.Length; offset += BlockSize){
            byte[] block = GetBlock(data, offset);

            if (encrypting){
                byte[] encrypted = cipher.EncryptBlock(Xor(block, previousBlock), key);
                SetBlock(result, offset, encrypted);
                previousBlock = encrypted;
            }
            else{
                byte[] decrypted = cipher.DecryptBlock(block, key);
                byte[] plain = Xor(decrypted, previousBlock);
                SetBlock(result, offset, plain);
                previousBlock = block;
            }
        }

        return result;
    }

    private static byte[] ProcessPCBC(byte[] data, ISymmetricCipher cipher, byte[] key, byte[] iv, bool encrypting){
        byte[] result = new byte[data.Length];
        byte[] previousPlainBlock = new byte[BlockSize];
        byte[] previousEncryptedBlock = (byte[])iv.Clone();

        for (int offset = 0; offset < data.Length; offset += BlockSize){
            byte[] block = GetBlock(data, offset);

            if (encrypting){
                byte[] mixed = Xor(Xor(block, previousPlainBlock), previousEncryptedBlock);
                byte[] encrypted = cipher.EncryptBlock(mixed, key);

                SetBlock(result, offset, encrypted);

                previousPlainBlock = block;
                previousEncryptedBlock = encrypted;
            }
            else{
                byte[] decrypted = cipher.DecryptBlock(block, key);
                byte[] plain = Xor(Xor(decrypted, previousPlainBlock), previousEncryptedBlock);

                SetBlock(result, offset, plain);

                previousPlainBlock = plain;
                previousEncryptedBlock = block;
            }
        }

        return result;
    }

    private static byte[] ProcessCFB(byte[] data, ISymmetricCipher cipher, byte[] key, byte[] iv, bool encrypting){
        byte[] result = new byte[data.Length];
        byte[] previousBlock = (byte[])iv.Clone();

        for (int offset = 0; offset < data.Length; offset += BlockSize){
            byte[] gamma = cipher.EncryptBlock(previousBlock, key);
            byte[] block = GetBlock(data, offset);
            byte[] processed = Xor(block, gamma);

            SetBlock(result, offset, processed);

            if (processed.Length == BlockSize)
                previousBlock = encrypting ? processed : block;
        }

        return result;
    }

    private static byte[] ProcessOFB(byte[] data, ISymmetricCipher cipher, byte[] key, byte[] iv){
        byte[] result = new byte[data.Length];
        byte[] previousBlock = (byte[])iv.Clone();

        for (int offset = 0; offset < data.Length; offset += BlockSize){
            previousBlock = cipher.EncryptBlock(previousBlock, key);

            byte[] block = GetBlock(data, offset);
            SetBlock(result, offset, Xor(block, previousBlock));
        }

        return result;
    }

    private static byte[] ProcessCTR(byte[] data, ISymmetricCipher cipher, byte[] key, byte[] iv){
        byte[] result = new byte[data.Length];

        for (int offset = 0, blockIndex = 0; offset < data.Length; offset += BlockSize, blockIndex++){
            byte[] counter = CounterAt(iv, (ulong)blockIndex);
            byte[] gamma = cipher.EncryptBlock(counter, key);
            byte[] block = GetBlock(data, offset);

            SetBlock(result, offset, Xor(block, gamma));
        }

        return result;
    }

    private static byte[] ProcessRandomDelta(byte[] data, ISymmetricCipher cipher, byte[] key, byte[] iv, ulong? randomDeltaStep){
        byte[] result = new byte[data.Length];
        int half = BlockSize / 2;

        ulong randomDeltaStart = ReadBigEndian(iv, 0, half);
        ulong step = randomDeltaStep ?? ReadBigEndian(iv, half, half);

        for (int offset = 0, blockIndex = 0; offset < data.Length; offset += BlockSize, blockIndex++){
            byte[] deltaBlock = RandomDeltaBlockAt(iv, randomDeltaStart, step, (ulong)blockIndex);
            byte[] gamma = cipher.EncryptBlock(deltaBlock, key);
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