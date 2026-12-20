namespace Crypto.Abstractions;

public interface ISymmetricCipher{
    byte AlgorithmId { get; }
    byte[] EncryptBlock(byte[] plaintext, byte[] key);
    byte[] DecryptBlock(byte[] ciphertext, byte[] key);

    internal PreparedCipher Prepare(byte[] key) =>
        new(block => EncryptBlock(block, key), block => DecryptBlock(block, key));
}

internal sealed class PreparedCipher(Func<byte[], byte[]> encrypt, Func<byte[], byte[]> decrypt, Action? clear = null) : IDisposable{
    public byte[] EncryptBlock(byte[] block) => encrypt(block);
    public byte[] DecryptBlock(byte[] block) => decrypt(block);
    public void Dispose() => clear?.Invoke();
}
