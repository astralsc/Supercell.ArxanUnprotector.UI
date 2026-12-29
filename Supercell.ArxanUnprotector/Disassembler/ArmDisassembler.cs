namespace Supercell.ArxanUnprotector.Disassembler;

using Supercell.ArxanUnprotector;
using Gee.External.Capstone.Arm;

public class ArmDisassembler : IDisposable
{
    private readonly CapstoneArmDisassembler _armDisassembler;
    private readonly CapstoneArmDisassembler _thumbDisassembler;

    public Dictionary<ArmRegisterId, int> Registers { get; }

    public ArmDisassembler(bool details = false)
    {
        _armDisassembler = new CapstoneArmDisassembler(ArmDisassembleMode.Arm);
        _armDisassembler.EnableSkipDataMode = true;
        _armDisassembler.EnableInstructionDetails = details;
        _thumbDisassembler = new CapstoneArmDisassembler(ArmDisassembleMode.Thumb);
        _thumbDisassembler.EnableSkipDataMode = true;
        _thumbDisassembler.EnableInstructionDetails = details;

        Registers = new Dictionary<ArmRegisterId, int>();

        foreach (ArmRegisterId register in Enum.GetValues<ArmRegisterId>())
        {
            if (!Registers.ContainsKey(register))
            {
                Registers.Add(register, 0);
            }
        }
    }

    public IEnumerable<ArmInstruction> Iterate(Library library)
    {
        byte[] data = library.GetSection(SectionType.Text, out int address).ToArray();
        return Iterate(data, address);
    }

    public IEnumerable<ArmInstruction> Iterate(byte[] data, int address)
    {
        foreach (ArmInstruction instruction in Iterate(data, address, false))
        {
            yield return instruction;
        }

        foreach (ArmInstruction instruction in Iterate(data, address & ~1, true))
        {
            yield return instruction;
        }
    }

    public IEnumerable<ArmInstruction> Iterate(byte[] data, int address, bool thumb)
    {
        if (thumb)
            address &= ~1;

        CapstoneArmDisassembler disassembler = thumb ? _thumbDisassembler : _armDisassembler;
        ArmInstruction previousInstruction = null;

        foreach (ArmInstruction instruction in disassembler.Iterate(data, address))
        {
            Registers[ArmRegisterId.ARM_REG_PC] = CalculateProgramCounterRegister(instruction, previousInstruction);
            yield return instruction;
            previousInstruction = instruction;
        }
    }

    public int CalculateProgramCounterRegister(ArmInstruction instruction, ArmInstruction previousInstruction)
    {
        int programCounter = instruction.DisassembleMode == ArmDisassembleMode.Arm ? 8 : 4;
        return (int) instruction.Address + programCounter;
    }

    public void Dispose()
    {
        _armDisassembler?.Dispose();
        _thumbDisassembler?.Dispose();
    }
}
