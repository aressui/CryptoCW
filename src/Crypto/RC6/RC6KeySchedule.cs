namespace Crypto.RC6;

public static class RC6KeySchedule{
    private const uint P32 = 0xB7E15163;
    private const uint Q32 = 0x9E3779B9;
    private const int Rounds = 20;

    public static uint[] Generate(byte[] key){
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length is < 1 or > 255)
            throw new ArgumentException("Длина ключа должна быть от 1 до 255 байт", nameof(key));

        int wordCount = (key.Length + 3) / 4;
        int scheduleLength = 2 * Rounds + 4;

        uint[] L = new uint[wordCount];
        uint[] S = new uint[scheduleLength];

        for (int i = key.Length - 1; i >= 0; i--){
            L[i / 4] = unchecked((L[i / 4] << 8) + key[i]);
        }

        S[0] = P32;

        for (int i = 1; i < scheduleLength; i++){
            S[i] = unchecked(S[i - 1] + Q32);
        }

        uint A = 0;
        uint B = 0;

        int sIndex = 0;
        int lIndex = 0;

        int iterations = 3 * Math.Max(scheduleLength, wordCount);

        for (int i = 0; i < iterations; i++){
            A = S[sIndex] = RC6Math.RotateLeft(unchecked(S[sIndex] + A + B), 3);
            B = L[lIndex] = RC6Math.RotateLeft(unchecked(L[lIndex] + A + B), (int)(A + B));

            sIndex = (sIndex + 1) % scheduleLength;
            lIndex = (lIndex + 1) % wordCount;
        }

        return S;
    }
}
