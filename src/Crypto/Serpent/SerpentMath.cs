namespace Crypto.Serpent;

public static class SerpentMath{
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
