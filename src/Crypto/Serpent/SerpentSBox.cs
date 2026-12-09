namespace Crypto.Serpent;

public static class SerpentSBox{
    private static readonly byte[][] SBoxes = {
        new byte[] { 3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12 },
        new byte[] { 15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4 },
        new byte[] { 8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2 },
        new byte[] { 0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14 },
        new byte[] { 1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13 },
        new byte[] { 15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1 },
        new byte[] { 7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0 },
        new byte[] { 1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6 }
    };

    public static void Apply(int box, bool inverse, ref uint x0, ref uint x1, ref uint x2, ref uint x3){
        if (box < 0 || box >= 8)
            throw new ArgumentOutOfRangeException(nameof(box));

        byte[] table = SBoxes[box];
        byte[] inverseTable = new byte[16];

        if (inverse){
            for (int i = 0; i < 16; i++)
                inverseTable[table[i]] = (byte)i;

            table = inverseTable;
        }

        uint y0 = 0;
        uint y1 = 0;
        uint y2 = 0;
        uint y3 = 0;

        for (int i = 0; i < 32; i++){
            int value = (int)(((x0 >> i) & 1) | (((x1 >> i) & 1) << 1) | (((x2 >> i) & 1) << 2) | (((x3 >> i) & 1) << 3));
            int result = table[value];

            y0 |= (uint)(result & 1) << i;
            y1 |= (uint)((result >> 1) & 1) << i;
            y2 |= (uint)((result >> 2) & 1) << i;
            y3 |= (uint)((result >> 3) & 1) << i;
        }

        x0 = y0;
        x1 = y1;
        x2 = y2;
        x3 = y3;
    }
}
