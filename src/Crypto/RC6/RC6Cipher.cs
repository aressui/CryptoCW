using System.Buffers.Binary;
using Crypto.Abstractions;

namespace Crypto.RC6;

public class RC6Cipher : ISymmetricCipher{
    private const int BlockSize = 16;
    private const int Rounds = 20;
    public byte AlgorithmId => 1;

    PreparedCipher ISymmetricCipher.Prepare(byte[] key){
        var keys = RC6KeySchedule.Generate(key);
        return new PreparedCipher(block => EncryptBlock(block, keys), block => DecryptBlock(block, keys), () => {
            Array.Clear(keys);
        });
    }

    public byte[] EncryptBlock(byte[] plaintext, byte[] key){
        if (plaintext == null)
            throw new ArgumentNullException(nameof(plaintext), "Исходный блок не может быть пустым");

        if (key == null)
            throw new ArgumentNullException(nameof(key), "Ключ не может быть пустым");

        if (plaintext.Length != BlockSize)
            throw new ArgumentException("Размер исходного блока должен составлять 16 байт", nameof(plaintext));

        return EncryptBlock(plaintext, RC6KeySchedule.Generate(key));
    }

    private static byte[] EncryptBlock(byte[] plaintext, uint[] S){
        uint A = BinaryPrimitives.ReadUInt32LittleEndian(plaintext.AsSpan(0, 4));
        uint B = BinaryPrimitives.ReadUInt32LittleEndian(plaintext.AsSpan(4, 4));
        uint C = BinaryPrimitives.ReadUInt32LittleEndian(plaintext.AsSpan(8, 4));
        uint D = BinaryPrimitives.ReadUInt32LittleEndian(plaintext.AsSpan(12, 4));

        B = unchecked(B + S[0]);
        D = unchecked(D + S[1]);

        for (int i = 1; i <= Rounds; i++){
            uint t = RC6Math.RotateLeft(unchecked(B * (2 * B + 1)), 5);
            uint u = RC6Math.RotateLeft(unchecked(D * (2 * D + 1)), 5);

            A = unchecked(RC6Math.RotateLeft(A ^ t, (int)u) + S[2 * i]);
            C = unchecked(RC6Math.RotateLeft(C ^ u, (int)t) + S[2 * i + 1]);

            uint temp = A;
            A = B;
            B = C;
            C = D;
            D = temp;
        }

        A = unchecked(A + S[42]);
        C = unchecked(C + S[43]);

        byte[] ciphertext = new byte[BlockSize];

        BinaryPrimitives.WriteUInt32LittleEndian(ciphertext.AsSpan(0, 4), A);
        BinaryPrimitives.WriteUInt32LittleEndian(ciphertext.AsSpan(4, 4), B);
        BinaryPrimitives.WriteUInt32LittleEndian(ciphertext.AsSpan(8, 4), C);
        BinaryPrimitives.WriteUInt32LittleEndian(ciphertext.AsSpan(12, 4), D);

        return ciphertext;
    }

    public byte[] DecryptBlock(byte[] ciphertext, byte[] key){
        if (ciphertext == null)
            throw new ArgumentNullException(nameof(ciphertext), "Зашифрованный блок не может быть пустым");

        if (key == null)
            throw new ArgumentNullException(nameof(key), "Ключ не может быть пустым");

        if (ciphertext.Length != BlockSize)
            throw new ArgumentException("Размер зашифрованного блока должен составлять 16 байт", nameof(ciphertext));

        return DecryptBlock(ciphertext, RC6KeySchedule.Generate(key));
    }

    private static byte[] DecryptBlock(byte[] ciphertext, uint[] S){
        uint A = BinaryPrimitives.ReadUInt32LittleEndian(ciphertext.AsSpan(0, 4));
        uint B = BinaryPrimitives.ReadUInt32LittleEndian(ciphertext.AsSpan(4, 4));
        uint C = BinaryPrimitives.ReadUInt32LittleEndian(ciphertext.AsSpan(8, 4));
        uint D = BinaryPrimitives.ReadUInt32LittleEndian(ciphertext.AsSpan(12, 4));

        C = unchecked(C - S[43]);
        A = unchecked(A - S[42]);

        for (int i = Rounds; i >= 1; i--){
            uint temp = D;
            D = C;
            C = B;
            B = A;
            A = temp;

            uint u = RC6Math.RotateLeft(unchecked(D * (2 * D + 1)), 5);
            uint t = RC6Math.RotateLeft(unchecked(B * (2 * B + 1)), 5);

            C = RC6Math.RotateRight(unchecked(C - S[2 * i + 1]), (int)t) ^ u;
            A = RC6Math.RotateRight(unchecked(A - S[2 * i]), (int)u) ^ t;
        }

        D = unchecked(D - S[1]);
        B = unchecked(B - S[0]);

        byte[] plaintext = new byte[BlockSize];

        BinaryPrimitives.WriteUInt32LittleEndian(plaintext.AsSpan(0, 4), A);
        BinaryPrimitives.WriteUInt32LittleEndian(plaintext.AsSpan(4, 4), B);
        BinaryPrimitives.WriteUInt32LittleEndian(plaintext.AsSpan(8, 4), C);
        BinaryPrimitives.WriteUInt32LittleEndian(plaintext.AsSpan(12, 4), D);

        return plaintext;
    }
}
