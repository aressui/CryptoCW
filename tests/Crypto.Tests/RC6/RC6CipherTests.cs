using Crypto.RC6;

namespace Crypto.Tests.RC6;

public class RC6CipherTests{
    [Fact]
    public void EncryptBlock_ShouldMatchKnownTestVector(){
        RC6Cipher cipher = new RC6Cipher();
        byte[] key = new byte[16];
        byte[] plaintext = new byte[16];
        byte[] expected = Convert.FromHexString("8FC3A53656B1F778C129DF4E9848A41E");
        byte[] result = cipher.EncryptBlock(plaintext, key);
        Assert.Equal(expected, result);
    }

    [Fact]
    public void DecryptBlock_ShouldRestoreOriginalBlock(){
        RC6Cipher cipher = new RC6Cipher();
        byte[] key = new byte[16];
        byte[] plaintext = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
        byte[] ciphertext = cipher.EncryptBlock(plaintext, key);
        byte[] result = cipher.DecryptBlock(ciphertext, key);
        Assert.Equal(plaintext, result);
    }

    [Fact]
    public void EncryptBlock_ShouldRejectIncorrectBlockSize(){
        RC6Cipher cipher = new RC6Cipher();
        byte[] plaintext = new byte[15];
        byte[] key = new byte[16];
        Assert.Throws<ArgumentException>(() => cipher.EncryptBlock(plaintext, key));
    }

    [Fact]
    public void DecryptBlock_ShouldRejectIncorrectBlockSize(){
        RC6Cipher cipher = new RC6Cipher();
        byte[] ciphertext = new byte[17];
        byte[] key = new byte[16];
        Assert.Throws<ArgumentException>(() => cipher.DecryptBlock(ciphertext, key));
    }
}
