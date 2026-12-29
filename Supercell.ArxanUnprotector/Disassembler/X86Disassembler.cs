namespace Supercell.ArxanUnprotector.Disassembler;

using Supercell.ArxanUnprotector;
using Gee.External.Capstone.X86;

public class X86Disassembler : IDisposable
{
    private readonly CapstoneX86Disassembler _x86Disassembler;

    public Dictionary<X86RegisterId, int> Registers { get; }

    public X86Disassembler(bool details = false)
    {
        _x86Disassembler = new CapstoneX86Disassembler(X86DisassembleMode.Bit32);
        _x86Disassembler.EnableSkipDataMode = true;
        _x86Disassembler.EnableInstructionDetails = details;

        Registers = new Dictionary<X86RegisterId, int>();

        foreach (X86RegisterId register in Enum.GetValues<X86RegisterId>())
        {
            if (!Registers.ContainsKey(register))
            {
                Registers.Add(register, 0);
            }
        }
    }

    public IEnumerable<X86Instruction> Iterate(Library library)
    {
        byte[] data = library.GetSection(SectionType.Text, out int address).ToArray();
        return Iterate(data, address);
    }

    public IEnumerable<X86Instruction> Iterate(byte[] data, int address)
    {
        foreach (X86Instruction instruction in _x86Disassembler.Iterate(data, address))
        {
            yield return instruction;
        }
    }

    public void Dispose()
    {
        _x86Disassembler?.Dispose();
    }
}
