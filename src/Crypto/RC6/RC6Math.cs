namespace Crypto.RC6;

public static class RC6Math{
    public static uint Add(uint x, uint y){
        return unchecked(x + y);
    }

    public static uint Subtract(uint x, uint y){
        return unchecked(x - y);
    }

    public static uint Multiply(uint x, uint y){
        return unchecked(x * y);
    }

    public static uint RotateLeft(uint value, int shift){
        shift &= 31;
        if (shift == 0)
            return value;

        return (value << shift) | (value >> (32 - shift));
    }

    public static uint RotateRight(uint value, int shift){
        shift &= 31;
        if (shift == 0)
            return value;

        return (value >> shift) | (value << (32 - shift));
    }
}
