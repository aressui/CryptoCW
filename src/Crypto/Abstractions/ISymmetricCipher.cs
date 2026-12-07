namespace Crypto.Abstractions;

public interface ISymmetricCipher{
    byte[] EncryptBlock(byte[] plaintext, byte[] key);
    byte[] DecryptBlock(byte[] ciphertext, byte[] key);
}
