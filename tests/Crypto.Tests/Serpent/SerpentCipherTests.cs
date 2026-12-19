using Crypto.Serpent;

namespace Crypto.Tests.Serpent;

public class SerpentCipherTests{
    [Fact]
    public void EncryptBlock_WithZeroKeyAndPlaintext_ReturnsExpectedCiphertext(){
        byte[] key = new byte[16];
        byte[] plaintext = new byte[16];
        byte[] expected = Convert.FromHexString("3620B17AE6A993D09618B8768266BAE9");

        SerpentCipher cipher = new SerpentCipher();

        byte[] ciphertext = cipher.EncryptBlock(plaintext, key);

        Assert.Equal(expected, ciphertext);
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void DecryptBlock_AfterEncryption_ReturnsOriginalPlaintext(int keyLength){
        byte[] key = new byte[keyLength];
        byte[] plaintext = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");

        SerpentCipher cipher = new SerpentCipher();

        byte[] ciphertext = cipher.EncryptBlock(plaintext, key);
        byte[] decrypted = cipher.DecryptBlock(ciphertext, key);

        Assert.Equal(plaintext, decrypted);
    }

    [Fact]
    public void EncryptBlock_WithInvalidBlockSize_ThrowsArgumentException(){
        byte[] key = new byte[16];
        byte[] plaintext = new byte[15];

        SerpentCipher cipher = new SerpentCipher();

        Assert.Throws<ArgumentException>(() => cipher.EncryptBlock(plaintext, key));
    }

    [Fact]
    public void EncryptBlock_WithInvalidKeySize_ThrowsArgumentException(){
        byte[] key = new byte[20];
        byte[] plaintext = new byte[16];

        SerpentCipher cipher = new SerpentCipher();

        Assert.Throws<ArgumentException>(() => cipher.EncryptBlock(plaintext, key));
    }
}
