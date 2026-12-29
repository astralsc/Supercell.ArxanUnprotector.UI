namespace Supercell.ArxanUnprotector.Strings.Providers;

using System.Buffers.Binary;
using Supercell.ArxanUnprotector;
using Supercell.ArxanUnprotector.Ranges;

/// <summary>
///     Cross-validates candidate (range table, key) address pairs found by constant propagation.
/// </summary>
internal static class StringEncryptionPairFinder
{
    private const int MinTableEntries = 100;
    private const int KeySize = 128;

    public static bool TryFindPair(
        Library library,
        IEnumerable<uint> candidates,
        IEnumerable<uint> keyHints,
        out RangeTable table,
        out EncryptedStringKey key)
    {
        table = null;
        key = default;

        int memorySize = library.MemorySize;
        List<uint> candidateList = candidates
            .Where(c => c >= 0x1000u && c < (uint) memorySize)
            .ToList();
        List<uint> hintList = keyHints
            .Where(c => c >= 0x1000u && (long) c + KeySize <= memorySize)
            .ToList();
        List<uint> distinct = candidateList
            .Concat(hintList)
            .Distinct()
            .ToList();

        var validTables = new List<(RangeTable Table, List<RangeTableEntry> Entries, List<int> SampleIndices)>();

        foreach (uint candidate in distinct)
        {
            int address = (int) candidate;
            if (!RangeTableUtils.TryReadRangeTable(library, address, out RangeTable rangeTable))
                continue;

            List<RangeTableEntry> entries = rangeTable.Entries;
            if (entries.Count < MinTableEntries)
                continue;

            validTables.Add((rangeTable, entries, BuildSampleIndices(entries.Count)));
        }

        if (validTables.Count == 0 || distinct.Count == 0)
            return false;

        Span<byte> memory = library.Take(0, memorySize);

        // Strings already decrypted (e.g. before re-encrypting): scoring against a key would match trivially
        // with sparse/zero keys. Verify the table via plaintext _wutf8Table and find the real static key slot
        // inside .data (Save persists .data, and Randomize overwrites the key bytes, so the key slot must
        // neither overlap the table nor any range entry).
        if (!library.IsStringsEncrypted)
        {
            Span<byte> dataSection = library.GetSection(SectionType.Data, out int dataAddress);
            long dataEnd = (long) dataAddress + dataSection.Length;

            if (dataAddress > 0 && dataSection.Length >= KeySize)
            {
                foreach ((RangeTable rangeTable, List<RangeTableEntry> entries, _) in validTables)
                {
                    if (!HasPlainWutf8AtEntryStart(memory, entries))
                        continue;

                    List<(long Start, long End)> occupied = BuildOccupiedIntervals(rangeTable, entries);

                    foreach (uint keyCandidate in OrderKeyCandidates(hintList, candidateList))
                    {
                        int keyAddress = (int) keyCandidate;
                        if (keyAddress < dataAddress || (long) keyAddress + KeySize > dataEnd)
                            continue;
                        if (OverlapsOccupied(occupied, keyAddress, (long) keyAddress + KeySize))
                            continue;
                        if (!HasNonZeroBytes(memory.Slice(keyAddress, KeySize)))
                            continue;

                        table = rangeTable;
                        key = new EncryptedStringKey(keyAddress, KeySize, library);
                        return true;
                    }
                }
            }

            return false;
        }

        var scored = new List<(double Score, int TableIndex, uint KeyAddress)>(validTables.Count * distinct.Count);

        for (int t = 0; t < validTables.Count; t++)
        {
            (_, List<RangeTableEntry> entries, List<int> sampleIndices) = validTables[t];

            foreach (uint keyCandidate in distinct)
            {
                int keyAddress = (int) keyCandidate;
                if (keyAddress <= 0 || (long) keyAddress + KeySize > memorySize)
                    continue;

                double score = ScorePair(memory, entries, sampleIndices, keyAddress);
                scored.Add((score, t, keyCandidate));
            }
        }

        if (scored.Count == 0)
            return false;

        scored.Sort((a, b) => b.Score.CompareTo(a.Score));

        // Best candidates first: prefer an exact decrypted _wutf8Table match at an entry start.
        int checkLimit = Math.Min(scored.Count, 128);
        for (int i = 0; i < checkLimit; i++)
        {
            (double score, int tableIndex, uint keyAddress) = scored[i];
            if (score < 0.4)
                break;

            List<RangeTableEntry> entries = validTables[tableIndex].Entries;
            if (HasWutf8AtEntryStart(memory, entries, (int) keyAddress))
            {
                table = validTables[tableIndex].Table;
                key = new EncryptedStringKey((int) keyAddress, KeySize, library);
                return true;
            }
        }

        // Fall back to strong printable-ASCII score when _wutf8Table is not aligned to an entry start.
        if (scored[0].Score >= 0.8)
        {
            table = validTables[scored[0].TableIndex].Table;
            key = new EncryptedStringKey((int) scored[0].KeyAddress, KeySize, library);
            return true;
        }

        return false;
    }

    private static bool HasNonZeroBytes(ReadOnlySpan<byte> bytes)
    {
        foreach (byte b in bytes)
        {
            if (b != 0)
                return true;
        }

        return false;
    }

    private static List<(long Start, long End)> BuildOccupiedIntervals(RangeTable table, List<RangeTableEntry> entries)
    {
        var intervals = new List<(long Start, long End)>(entries.Count + 1)
        {
            ((long) table.StartAddress, (long) table.EndAddress)
        };

        foreach (RangeTableEntry entry in entries)
        {
            if (entry.Address >= 0 && entry.Length > 0)
                intervals.Add(((long) entry.Address, (long) entry.Address + entry.Length));
        }

        intervals.Sort((a, b) => a.Start.CompareTo(b.Start));

        var merged = new List<(long Start, long End)>(intervals.Count);
        foreach ((long start, long end) in intervals)
        {
            if (merged.Count > 0 && start <= merged[^1].End)
            {
                if (end > merged[^1].End)
                    merged[^1] = (merged[^1].Start, end);
            }
            else
            {
                merged.Add((start, end));
            }
        }

        return merged;
    }

    private static bool OverlapsOccupied(List<(long Start, long End)> occupied, long start, long end)
    {
        int lo = 0;
        int hi = occupied.Count - 1;

        while (lo <= hi)
        {
            int mid = (lo + hi) >> 1;
            (long intervalStart, long intervalEnd) = occupied[mid];

            if (end <= intervalStart)
                hi = mid - 1;
            else if (start >= intervalEnd)
                lo = mid + 1;
            else
                return true;
        }

        return false;
    }

    private static IEnumerable<uint> OrderKeyCandidates(List<uint> keyHints, List<uint> candidates)
    {
        Dictionary<uint, int> hintCounts = CountByAddress(keyHints);
        foreach (KeyValuePair<uint, int> pair in hintCounts.OrderByDescending(kv => kv.Value).ThenBy(kv => kv.Key))
            yield return pair.Key;

        foreach (KeyValuePair<uint, int> pair in CountByAddress(candidates)
                     .Where(kv => !hintCounts.ContainsKey(kv.Key))
                     .OrderByDescending(kv => kv.Value).ThenBy(kv => kv.Key))
            yield return pair.Key;
    }

    private static Dictionary<uint, int> CountByAddress(List<uint> values)
    {
        var counts = new Dictionary<uint, int>();
        foreach (uint value in values)
        {
            counts.TryGetValue(value, out int count);
            counts[value] = count + 1;
        }

        return counts;
    }

    internal static bool TryReadUInt32(Library library, long address, out uint value)
    {
        value = 0;
        if (address < 0 || address + 4 > library.MemorySize)
            return false;

        value = BinaryPrimitives.ReadUInt32LittleEndian(library.Take((int) address, 4));
        return true;
    }

    private static List<int> BuildSampleIndices(int count)
    {
        var indices = new List<int>(180);
        for (int i = 0; i < Math.Min(60, count); i++)
            indices.Add(i);

        int step = Math.Max(1, count / 120);
        int added = 0;
        for (int i = 0; i < count && added < 120; i += step, added++)
            indices.Add(i);

        return indices;
    }

    private static double ScorePair(
        ReadOnlySpan<byte> memory,
        List<RangeTableEntry> entries,
        List<int> sampleIndices,
        int keyAddress)
    {
        if (keyAddress <= 0 || (long) keyAddress + KeySize > memory.Length)
            return 0;

        ReadOnlySpan<byte> key = memory.Slice(keyAddress, KeySize);
        double scoreSum = 0;
        long total = 0;

        foreach (int index in sampleIndices)
        {
            RangeTableEntry entry = entries[index];
            int a = entry.Address;
            int size = entry.Length;
            if (a < 0 || (long) a + size > memory.Length)
                return 0;

            int limit = Math.Min(size, KeySize);
            for (int j = 0; j < limit; j++)
            {
                int b = memory[a + j] ^ key[j];
                total++;

                if (b is >= 0x20 and <= 0x7e || b is 9 or 10 or 13)
                {
                    scoreSum += 1.0;
                }
                else if (b == 0)
                {
                    bool nextIsZeroOrEnd = j == limit - 1 || (memory[a + j + 1] ^ key[j + 1]) == 0;
                    scoreSum += nextIsZeroOrEnd ? 0.25 : 0.05;
                }
            }
        }

        return scoreSum / Math.Max(1, total);
    }

    private static bool HasWutf8AtEntryStart(ReadOnlySpan<byte> memory, List<RangeTableEntry> entries, int keyAddress)
    {
        if (keyAddress <= 0 || (long) keyAddress + KeySize > memory.Length)
            return false;

        ReadOnlySpan<byte> key = memory.Slice(keyAddress, KeySize);
        ReadOnlySpan<byte> wutf8 = Library.Wutf8Table;

        foreach (RangeTableEntry entry in entries)
        {
            int a = entry.Address;
            if (a < 0 || (long) a + wutf8.Length > memory.Length)
                continue;

            int j = 0;
            for (; j < 16; j++)
            {
                if (memory[a + j] != (byte) (wutf8[j] ^ key[j]))
                    break;
            }

            if (j < 16)
                continue;

            for (j = 128; j < 144; j++)
            {
                if (memory[a + j] != (byte) (wutf8[j] ^ key[j - KeySize]))
                    break;
            }

            if (j < 144)
                continue;

            bool match = true;
            for (int k = 144; k < wutf8.Length; k++)
            {
                if (memory[a + k] != (byte) (wutf8[k] ^ key[k & (KeySize - 1)]))
                {
                    match = false;
                    break;
                }
            }

            if (match)
                return true;
        }

        return false;
    }

    private static bool HasPlainWutf8AtEntryStart(ReadOnlySpan<byte> memory, List<RangeTableEntry> entries)
    {
        ReadOnlySpan<byte> wutf8 = Library.Wutf8Table;

        foreach (RangeTableEntry entry in entries)
        {
            int a = entry.Address;
            if (a >= 0 && (long) a + wutf8.Length <= memory.Length &&
                memory.Slice(a, wutf8.Length).SequenceEqual(wutf8))
            {
                return true;
            }
        }

        return false;
    }
}
