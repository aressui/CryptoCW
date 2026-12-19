using Crypto.Abstractions;
using Crypto.Modes;
using Crypto.Padding;
using Crypto.RC6;
using Crypto.Serpent;

namespace Crypto.Tests.Modes;

public class ModeProcessorTests{
    private readonly byte[] _key = new byte[16];
    private readonly byte[] _iv = new byte[16];

    [Fact]
    public void AllModesAndPaddingShouldEncryptAndDecryptCorrectly(){
        ISymmetricCipher[] ciphers = {
            new RC6Cipher(),
            new SerpentCipher()
        };

        EncryptionMode[] modes = Enum.GetValues<EncryptionMode>();
        PaddingMode[] paddingModes = Enum.GetValues<PaddingMode>();

        byte[][] testData = {
            Array.Empty<byte>(),
            new byte[16],
            new byte[32],
            new byte[37]
        };

        foreach (ISymmetricCipher cipher in ciphers){
            foreach (EncryptionMode mode in modes){
                foreach (PaddingMode paddingMode in paddingModes){
                    foreach (byte[] plaintext in testData){
                        byte[]? iv = mode == EncryptionMode.ECB ? null : _iv;

                        byte[] encrypted = ModeProcessor.Encrypt(plaintext, cipher, _key, mode, paddingMode, iv);
                        byte[] decrypted = ModeProcessor.Decrypt(encrypted, cipher, _key, mode, paddingMode, iv, plaintext.Length);

                        Assert.Equal(plaintext, decrypted);
                    }
                }
            }
        }
    }

    [Fact]
    public void EncryptionShouldNotModifyOriginalData(){
        ISymmetricCipher cipher = new RC6Cipher();
        byte[] plaintext = { 1, 2, 3, 4, 5, 6, 7, 8, 9 };
        byte[] original = (byte[])plaintext.Clone();

        ModeProcessor.Encrypt(plaintext, cipher, _key, EncryptionMode.CTR, PaddingMode.PKCS7, _iv);

        Assert.Equal(original, plaintext);
    }

    [Fact]
    public void DifferentKeysShouldProduceDifferentCiphertexts(){
        ISymmetricCipher cipher = new RC6Cipher();
        byte[] plaintext = new byte[16];
        byte[] firstKey = new byte[16];
        byte[] secondKey = new byte[16];

        secondKey[0] = 1;

        byte[] firstResult = ModeProcessor.Encrypt(plaintext, cipher, firstKey, EncryptionMode.CBC, PaddingMode.PKCS7, _iv);
        byte[] secondResult = ModeProcessor.Encrypt(plaintext, cipher, secondKey, EncryptionMode.CBC, PaddingMode.PKCS7, _iv);

        Assert.NotEqual(firstResult, secondResult);
    }
}