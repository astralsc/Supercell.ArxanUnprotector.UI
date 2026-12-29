namespace Supercell.ArxanUnprotector;

using Supercell.ArxanUnprotector.Ranges.Providers;
using Supercell.ArxanUnprotector.Strings.Providers;
using ELFSharp.ELF;
using ELFSharp.ELF.Sections;
using ELFSharp.ELF.Segments;

public class AndroidLibrary : Library
{
    private readonly IELF _elf;

    public AndroidLibrary(string path) : this(path, IsX86Machine(path))
    {
    }

    private AndroidLibrary(string path, bool isX86)
        : base(new GenericMemoryRangeTableProvider(),
            isX86 ? new X86StringEncryptionService() : (IStringEncryptionService) new ArmStringEncryptionService())
    {
        _elf = ELFReader.Load(path);
        _fileData = File.ReadAllBytes(path);

        long maxMemoryAddress = 0;

        foreach (Segment<uint> segment in _elf.Segments.Where(s => s.Type == SegmentType.Load).Cast<Segment<uint>>())
        {
            long end = (long) segment.Address + segment.Size;
            if (end > maxMemoryAddress)
                maxMemoryAddress = end;
        }

        foreach (ISection section in _elf.Sections)
        {
            if (section is Section<uint> s && s.Type != ELFSharp.ELF.Sections.SectionType.NoBits)
            {
                long end = (long) s.LoadAddress + s.Size;
                if (end > maxMemoryAddress)
                    maxMemoryAddress = end;
            }
        }

        if (maxMemoryAddress > int.MaxValue)
            throw new NotSupportedException("Library address space is too large.");

        _memoryData = new byte[(int) maxMemoryAddress];

        foreach (ISection section in _elf.Sections)
        {
            if (section is Section<uint> s && s.Type != ELFSharp.ELF.Sections.SectionType.NoBits && s.Size > 0)
            {
                long sourceOffset = s.Offset;
                long destinationOffset = s.LoadAddress;
                long length = Math.Min(Math.Min(s.Size, _fileData.Length - sourceOffset), _memoryData.Length - destinationOffset);

                if (sourceOffset >= 0 && destinationOffset >= 0 && length > 0)
                    _fileData.AsSpan((int) sourceOffset, (int) length)
                        .CopyTo(_memoryData.AsSpan((int) destinationOffset, (int) length));
            }
        }

        MakeRelocation();

        _elf.Dispose();
    }

    public override IEnumerable<int> InitFunctions => ReadFunctionArray(".init_array");

    public override IEnumerable<int> FiniFunctions => ReadFunctionArray(".fini_array");

    public override int SectionCount => _elf.Sections.Count;

    public override Span<byte> GetSection(SectionType type, out int address)
    {
        string name = type switch
        {
            SectionType.Data => ".data",
            SectionType.Text => ".text",
            _ => throw new ArgumentOutOfRangeException(nameof(type), type, null)
        };

        return GetSectionByName(name, out address);
    }

    public override Span<byte> GetSectionAt(int index, out int address)
    {
        address = 0;
        if (index < 0 || index >= _elf.Sections.Count)
            return Span<byte>.Empty;

        if (_elf.GetSection(index) is not Section<uint> section || section.Type == ELFSharp.ELF.Sections.SectionType.NoBits)
            return Span<byte>.Empty;

        return GetMemorySpan(section.LoadAddress, section.Size, out address);
    }

    public override Span<byte> Take(int address)
    {
        if (address < 0 || address > _memoryData.Length)
            throw new ArgumentOutOfRangeException(nameof(address));

        return _memoryData.AsSpan(address);
    }

    public override Span<byte> Take(int address, int length)
    {
        if (address < 0 || address > _memoryData.Length)
            throw new ArgumentOutOfRangeException(nameof(address));
        if (length < 0)
            throw new ArgumentOutOfRangeException(nameof(length));

        if ((long) address + length > _memoryData.Length)
            length = _memoryData.Length - address;

        return _memoryData.AsSpan(address, length);
    }

    public override void Save(string filePath)
    {
        foreach (ISection section in _elf.Sections)
        {
            if (section is Section<uint> bitSection && bitSection.Name == ".data" &&
                bitSection.Type != ELFSharp.ELF.Sections.SectionType.NoBits)
            {
                long sourceOffset = bitSection.LoadAddress;
                long destinationOffset = bitSection.Offset;
                long length = Math.Min(Math.Min(bitSection.Size, _memoryData.Length - sourceOffset),
                    _fileData.Length - destinationOffset);

                if (sourceOffset >= 0 && destinationOffset >= 0 && length > 0)
                    Array.Copy(_memoryData, (int) sourceOffset, _fileData, (int) destinationOffset, (int) length);
            }
        }

        File.WriteAllBytes(filePath, _fileData);
    }

    private IEnumerable<int> ReadFunctionArray(string sectionName)
    {
        Span<byte> data = GetSectionByName(sectionName, out _);
        List<int> addresses = new List<int>(data.Length / 4);

        while (data.Length >= 4)
        {
            addresses.Add(BitConverter.ToInt32(data.Slice(0, 4)));
            data = data.Slice(4);
        }

        return addresses;
    }

    private Span<byte> GetSectionByName(string name, out int address)
    {
        Section<uint> section = _elf.Sections.OfType<Section<uint>>()
            .FirstOrDefault(s => s.Name == name && s.Type != ELFSharp.ELF.Sections.SectionType.NoBits);

        if (section == null)
        {
            address = 0;
            return Span<byte>.Empty;
        }

        return GetMemorySpan(section.LoadAddress, section.Size, out address);
    }

    private Span<byte> GetMemorySpan(ulong loadAddress, ulong size, out int address)
    {
        address = 0;
        if (loadAddress >= (ulong) _memoryData.Length)
            return Span<byte>.Empty;

        long start = (long) loadAddress;
        long length = Math.Min((long) size, _memoryData.Length - start);
        if (length <= 0)
            return Span<byte>.Empty;

        address = (int) start;
        return _memoryData.AsSpan(address, (int) length);
    }

    private void MakeRelocation()
    {
        SymbolTable<uint> symbolTable = _elf.Sections.OfType<SymbolTable<uint>>().FirstOrDefault();
        List<SymbolEntry<uint>> symbols = symbolTable?.Entries.ToList();

        foreach (Section<uint> section in _elf.Sections
                     .Where(s => s.Type == ELFSharp.ELF.Sections.SectionType.Relocation)
                     .Cast<Section<uint>>())
        {
            byte[] data = section.GetContents();

            for (int i = 0; i + 8 <= data.Length; i += 8)
            {
                uint offset = BitConverter.ToUInt32(data, i);
                uint info = BitConverter.ToUInt32(data, i + 4);

                uint symbolIndex = info >> 8;
                uint type = info & 0xFF;

                if ((long) offset + 4 > _memoryData.Length)
                    continue;

                if (type == 2 && symbols != null && symbolIndex < (uint) symbols.Count)
                {
                    uint value = symbols[(int) symbolIndex].Value;

                    _memoryData[offset] = (byte) (value & 0xFF);
                    _memoryData[offset + 1] = (byte) ((value >> 8) & 0xFF);
                    _memoryData[offset + 2] = (byte) ((value >> 16) & 0xFF);
                    _memoryData[offset + 3] = (byte) ((value >> 24) & 0xFF);
                }
            }
        }
    }

    private static bool IsX86Machine(string path)
    {
        using IELF elf = ELFReader.Load(path);
        return elf.Machine == Machine.Intel386;
    }
}
