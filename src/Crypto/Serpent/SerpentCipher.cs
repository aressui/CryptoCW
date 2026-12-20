using System.Buffers.Binary;
using Crypto.Abstractions;

namespace Crypto.Serpent;

public class SerpentCipher : ISymmetricCipher{
    public byte AlgorithmId => 2;
    private const int BlockSize = 16;

    PreparedCipher ISymmetricCipher.Prepare(byte[] key){
        var keys = SerpentKeySchedule.Generate(key);
        return new PreparedCipher(block => EncryptBlock(block, keys), block => DecryptBlock(block, keys), () => {
            foreach (uint[] round in keys)
                Array.Clear(round);
        });
    }

    public byte[] EncryptBlock(byte[] plaintext, byte[] key){
        if (plaintext == null)
            throw new ArgumentNullException(nameof(plaintext), "Исходный блок не может быть пустым");

        if (key == null)
            throw new ArgumentNullException(nameof(key), "Ключ не может быть пустым");

        if (plaintext.Length != BlockSize)
            throw new ArgumentException("Размер исходного блока должен составлять 16 байт", nameof(plaintext));

        return EncryptBlock(plaintext, SerpentKeySchedule.Generate(key));
    }

    private static byte[] EncryptBlock(byte[] plaintext, uint[][] roundKeys){
        uint x0 = BinaryPrimitives.ReadUInt32LittleEndian(plaintext.AsSpan(0, 4));
        uint x1 = BinaryPrimitives.ReadUInt32LittleEndian(plaintext.AsSpan(4, 4));
        uint x2 = BinaryPrimitives.ReadUInt32LittleEndian(plaintext.AsSpan(8, 4));
        uint x3 = BinaryPrimitives.ReadUInt32LittleEndian(plaintext.AsSpan(12, 4));

        for (int i = 0; i < 32; i++){
            x0 ^= roundKeys[i][0];
            x1 ^= roundKeys[i][1];
            x2 ^= roundKeys[i][2];
            x3 ^= roundKeys[i][3];

            SerpentSBox.Apply(i & 7, false, ref x0, ref x1, ref x2, ref x3);

            if (i < 31)
                LinearTransform(ref x0, ref x1, ref x2, ref x3);
            else{
                x0 ^= roundKeys[32][0];
                x1 ^= roundKeys[32][1];
                x2 ^= roundKeys[32][2];
                x3 ^= roundKeys[32][3];
            }
        }

        byte[] ciphertext = new byte[BlockSize];

        BinaryPrimitives.WriteUInt32LittleEndian(ciphertext.AsSpan(0, 4), x0);
        BinaryPrimitives.WriteUInt32LittleEndian(ciphertext.AsSpan(4, 4), x1);
        BinaryPrimitives.WriteUInt32LittleEndian(ciphertext.AsSpan(8, 4), x2);
        BinaryPrimitives.WriteUInt32LittleEndian(ciphertext.AsSpan(12, 4), x3);

        return ciphertext;
    }

    public byte[] DecryptBlock(byte[] ciphertext, byte[] key){
        if (ciphertext == null)
            throw new ArgumentNullException(nameof(ciphertext), "Зашифрованный блок не может быть пустым");

        if (key == null)
            throw new ArgumentNullException(nameof(key), "Ключ не может быть пустым");

        if (ciphertext.Length != BlockSize)
            throw new ArgumentException("Размер зашифрованного блока должен составлять 16 байт", nameof(ciphertext));

        return DecryptBlock(ciphertext, SerpentKeySchedule.Generate(key));
    }

    private static byte[] DecryptBlock(byte[] ciphertext, uint[][] roundKeys){
        uint x0 = BinaryPrimitives.ReadUInt32LittleEndian(ciphertext.AsSpan(0, 4));
        uint x1 = BinaryPrimitives.ReadUInt32LittleEndian(ciphertext.AsSpan(4, 4));
        uint x2 = BinaryPrimitives.ReadUInt32LittleEndian(ciphertext.AsSpan(8, 4));
        uint x3 = BinaryPrimitives.ReadUInt32LittleEndian(ciphertext.AsSpan(12, 4));

        x0 ^= roundKeys[32][0];
        x1 ^= roundKeys[32][1];
        x2 ^= roundKeys[32][2];
        x3 ^= roundKeys[32][3];

        SerpentSBox.Apply(7, true, ref x0, ref x1, ref x2, ref x3);

        x0 ^= roundKeys[31][0];
        x1 ^= roundKeys[31][1];
        x2 ^= roundKeys[31][2];
        x3 ^= roundKeys[31][3];

        for (int i = 30; i >= 0; i--){
            InverseLinearTransform(ref x0, ref x1, ref x2, ref x3);

            SerpentSBox.Apply(i & 7, true, ref x0, ref x1, ref x2, ref x3);

            x0 ^= roundKeys[i][0];
            x1 ^= roundKeys[i][1];
            x2 ^= roundKeys[i][2];
            x3 ^= roundKeys[i][3];
        }

        byte[] plaintext = new byte[BlockSize];

        BinaryPrimitives.WriteUInt32LittleEndian(plaintext.AsSpan(0, 4), x0);
        BinaryPrimitives.WriteUInt32LittleEndian(plaintext.AsSpan(4, 4), x1);
        BinaryPrimitives.WriteUInt32LittleEndian(plaintext.AsSpan(8, 4), x2);
        BinaryPrimitives.WriteUInt32LittleEndian(plaintext.AsSpan(12, 4), x3);

        return plaintext;
    }

    private static void LinearTransform(ref uint x0, ref uint x1, ref uint x2, ref uint x3){
        x0 = SerpentMath.RotateLeft(x0, 13);
        x2 = SerpentMath.RotateLeft(x2, 3);

        x1 ^= x0 ^ x2;
        x3 ^= x2 ^ (x0 << 3);

        x1 = SerpentMath.RotateLeft(x1, 1);
        x3 = SerpentMath.RotateLeft(x3, 7);

        x0 ^= x1 ^ x3;
        x2 ^= x3 ^ (x1 << 7);

        x0 = SerpentMath.RotateLeft(x0, 5);
        x2 = SerpentMath.RotateLeft(x2, 22);
    }

    private static void InverseLinearTransform(ref uint x0, ref uint x1, ref uint x2, ref uint x3){
        x0 = SerpentMath.RotateRight(x0, 5);
        x2 = SerpentMath.RotateRight(x2, 22);

        x2 ^= x3 ^ (x1 << 7);
        x0 ^= x1 ^ x3;

        x1 = SerpentMath.RotateRight(x1, 1);
        x3 = SerpentMath.RotateRight(x3, 7);

        x3 ^= x2 ^ (x0 << 3);
        x1 ^= x0 ^ x2;

        x0 = SerpentMath.RotateRight(x0, 13);
        x2 = SerpentMath.RotateRight(x2, 3);
    }
}
