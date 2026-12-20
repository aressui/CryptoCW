namespace Crypto.Abstractions;

public interface ISymmetricCipher{
    byte AlgorithmId { get; }
    byte[] EncryptBlock(byte[] plaintext, byte[] key);
    byte[] DecryptBlock(byte[] ciphertext, byte[] key);
}