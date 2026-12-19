using System.Security.Cryptography;

namespace Crypto.Padding;

public static class PaddingService
{
    public static byte[] AddPadding(byte[] data, int blockSize, PaddingMode paddingMode)
    {
        ArgumentNullException.ThrowIfNull(data);
        ValidateBlockSize(blockSize);

        if (!Enum.IsDefined(paddingMode))
            throw new ArgumentException("Неизвестный режим набивки", nameof(paddingMode));

        int paddingLength = blockSize - data.Length % blockSize;

        if (paddingMode == PaddingMode.Zeros && data.Length % blockSize == 0)
            paddingLength = 0;

        byte[] result = new byte[data.Length + paddingLength];
        Array.Copy(data, result, data.Length);

        if (paddingMode == PaddingMode.Zeros)
            return result;

        if (paddingMode == PaddingMode.PKCS7)
        {
            for (int i = data.Length; i < result.Length; i++)
                result[i] = (byte)paddingLength;

            return result;
        }

        if (paddingMode == PaddingMode.ANSI_X923)
        {
            result[result.Length - 1] = (byte)paddingLength;
            return result;
        }

        if (paddingMode == PaddingMode.ISO_10126)
        {
            if (paddingLength > 1)
                RandomNumberGenerator.Fill(result.AsSpan(data.Length, paddingLength - 1));

            result[result.Length - 1] = (byte)paddingLength;
            return result;
        }

        return result;
    }

    public static byte[] RemovePadding(byte[] data, int blockSize, PaddingMode paddingMode, int? originalLength = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        ValidateBlockSize(blockSize);

        if (!Enum.IsDefined(paddingMode))
            throw new ArgumentException("Неизвестный режим набивки", nameof(paddingMode));

        if (data.Length == 0)
        {
            if (paddingMode == PaddingMode.Zeros && originalLength == 0)
                return Array.Empty<byte>();

            throw new ArgumentException("Нет данных для удаления набивки", nameof(data));
        }

        if (data.Length % blockSize != 0)
            throw new ArgumentException("Размер данных не кратен размеру блока", nameof(data));

        if (paddingMode == PaddingMode.Zeros)
        {
            if (originalLength == null)
                throw new ArgumentException("Для удаления нулевой набивки необходимо знать исходный размер данных", nameof(originalLength));

            if (originalLength < 0 || originalLength > data.Length || data.Length - originalLength >= blockSize)
                throw new ArgumentException("Некорректный исходный размер данных", nameof(originalLength));

            for (int i = originalLength.Value; i < data.Length; i++)
            {
                if (data[i] != 0)
                    throw new ArgumentException("Некорректная нулевая набивка");
            }

            byte[] result = new byte[originalLength.Value];
            Array.Copy(data, result, result.Length);
            return result;
        }

        int paddingLength = data[data.Length - 1];

        if (paddingLength <= 0 || paddingLength > blockSize || paddingLength > data.Length)
            throw new ArgumentException("Некорректная набивка");

        if (paddingMode == PaddingMode.PKCS7)
        {
            for (int i = data.Length - paddingLength; i < data.Length; i++)
            {
                if (data[i] != paddingLength)
                    throw new ArgumentException("Некорректная набивка");
            }
        }

        if (paddingMode == PaddingMode.ANSI_X923)
        {
            for (int i = data.Length - paddingLength; i < data.Length - 1; i++)
            {
                if (data[i] != 0)
                    throw new ArgumentException("Некорректная набивка");
            }
        }

        byte[] unpaddedResult = new byte[data.Length - paddingLength];
        Array.Copy(data, unpaddedResult, unpaddedResult.Length);

        return unpaddedResult;
    }

    private static void ValidateBlockSize(int blockSize)
    {
        if (blockSize < 1 || blockSize > 255)
            throw new ArgumentOutOfRangeException(nameof(blockSize), "Размер блока должен быть от 1 до 255 байт");
    }
}