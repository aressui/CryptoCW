using System.Buffers.Binary;

namespace Crypto.Serpent;

public static class SerpentKeySchedule{
    private const uint Phi = 0x9E3779B9;

    public static uint[][] Generate(byte[] key){
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length != 16 && key.Length != 24 && key.Length != 32)
            throw new ArgumentException("Длина ключа должна составлять 16, 24 или 32 байта", nameof(key));

        byte[] paddedKey = new byte[32];
        Array.Copy(key, paddedKey, key.Length);

        if (key.Length < 32)
            paddedKey[key.Length] = 1;

        uint[] words = new uint[140];

        for (int i = 0; i < 8; i++)
            words[i] = BinaryPrimitives.ReadUInt32LittleEndian(paddedKey.AsSpan(i * 4, 4));

        for (int i = 0; i < 132; i++){
            words[i + 8] = SerpentMath.RotateLeft(words[i] ^ words[i + 3] ^ words[i + 5] ^ words[i + 7] ^ Phi ^ (uint)i, 11);
        }

        uint[][] roundKeys = new uint[33][];

        for (int i = 0; i < 33; i++){
            uint x0 = words[8 + 4 * i];
            uint x1 = words[8 + 4 * i + 1];
            uint x2 = words[8 + 4 * i + 2];
            uint x3 = words[8 + 4 * i + 3];

            SerpentSBox.Apply((3 - i) & 7, false, ref x0, ref x1, ref x2, ref x3);

            roundKeys[i] = new uint[] { x0, x1, x2, x3 };
        }

        return roundKeys;
    }
}
