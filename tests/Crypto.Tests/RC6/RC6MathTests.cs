using Crypto.RC6;

namespace Crypto.Tests.RC6;

public class RC6MathTests{
    [Fact]
    public void Add_ShouldWrapAround(){
        uint result = RC6Math.Add(uint.MaxValue, 1);
        Assert.Equal(0u, result);
    }

    [Fact]
    public void Subtract_ShouldWrapAround(){
        uint result = RC6Math.Subtract(0, 1);
        Assert.Equal(uint.MaxValue, result);
    }

    [Fact]
    public void Multiply_ShouldWrapAround(){
        uint result = RC6Math.Multiply(uint.MaxValue, 2);
        Assert.Equal(0xFFFFFFFEu, result);
    }

    [Fact]
    public void RotateLeft_ShouldRotateBitsCorrectly(){
        uint result = RC6Math.RotateLeft(0x80000001u, 1);
        Assert.Equal(0x00000003u, result);
    }

    [Fact]
    public void RotateRight_ShouldRotateBitsCorrectly(){
        uint result = RC6Math.RotateRight(0x80000001u, 1);
        Assert.Equal(0xC0000000u, result);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(32)]
    [InlineData(64)]
    public void RotateLeft_ShouldHandleFullCycles(int shift){
        uint value = 0x12345678u;
        Assert.Equal(value, RC6Math.RotateLeft(value, shift));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(32)]
    [InlineData(64)]
    public void RotateRight_ShouldHandleFullCycles(int shift){
        uint value = 0x12345678u;
        Assert.Equal(value, RC6Math.RotateRight(value, shift));
    }
}
