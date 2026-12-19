using Crypto.RC6;

namespace Crypto.Tests.RC6;

public class RC6KeyScheduleTests{
    [Fact]
    public void Generate_ShouldReturn44Words(){
        byte[] key = new byte[16];
        uint[] result = RC6KeySchedule.Generate(key);
        Assert.Equal(44, result.Length);
    }

    [Fact]
    public void Generate_ShouldReturnExpectedValuesForZeroKey(){
        byte[] key = new byte[16];
        uint[] result = RC6KeySchedule.Generate(key);
        Assert.Equal(0x2A66311Cu, result[0]);
        Assert.Equal(0x9B17852Du, result[1]);
        Assert.Equal(0x8108B207u, result[2]);
        Assert.Equal(0x39D14185u, result[3]);
    }

    [Fact]
    public void Generate_ShouldRejectEmptyKey(){
        Assert.Throws<ArgumentException>(() => RC6KeySchedule.Generate(Array.Empty<byte>()));
    }

    [Fact]
    public void Generate_ShouldRejectKeyLongerThan255Bytes(){
        byte[] key = new byte[256];
        Assert.Throws<ArgumentException>(() => RC6KeySchedule.Generate(key));
    }

    [Fact]
    public void Generate_ShouldRejectNullKey(){
        Assert.Throws<ArgumentNullException>(() => RC6KeySchedule.Generate(null!));
    }
}
