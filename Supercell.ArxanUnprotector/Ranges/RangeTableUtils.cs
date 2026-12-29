namespace Supercell.ArxanUnprotector.Ranges;

using Supercell.ArxanUnprotector;

public static class RangeTableUtils
{
    public static bool TryReadRangeTable(Library library, int address, out RangeTable rangeTable)
    {
        if (address <= 0 || (long) address + RangeTable.EntrySize + 8 > library.MemorySize)
        {
            rangeTable = null;
            return false;
        }

        Span<byte> data = library.Take(address);
        int numEntries = 0;

        while (data.Length >= RangeTable.EntrySize + 8)
        {
            RangeTable.ParseRange(data, address, out int dataAddress, out int dataLength);

            if (dataLength == 0)
            {
                if (numEntries >= 5)
                {
                    long endAddress = (long) address + numEntries * (long) RangeTable.EntrySize + 20;
                    if (endAddress <= library.MemorySize)
                    {
                        rangeTable = new RangeTable(address, (int) endAddress, library);
                        return true;
                    }
                }

                rangeTable = null;
                return false;
            }

            if (dataAddress <= 0 || dataAddress >= library.MemorySize)
            {
                rangeTable = null;
                return false;
            }

            if (dataLength <= 0 || (long) dataAddress + dataLength > library.MemorySize)
            {
                rangeTable = null;
                return false;
            }

            data = data.Slice(RangeTable.EntrySize);
            numEntries++;
        }

        rangeTable = null;
        return false;
    }
}
