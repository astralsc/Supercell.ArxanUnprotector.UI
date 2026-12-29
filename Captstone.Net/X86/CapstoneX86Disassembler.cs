namespace Gee.External.Capstone.X86;

/// <summary>
///     Capstone X86 Disassembler.
/// </summary>
public sealed class CapstoneX86Disassembler : CapstoneDisassembler<X86DisassembleMode, X86Instruction,
    X86InstructionDetail, X86InstructionGroup, X86InstructionGroupId, X86InstructionId, X86Register, X86RegisterId>
{
    /// <summary>
    ///     Create a Capstone X86 Disassembler.
    /// </summary>
    public CapstoneX86Disassembler(X86DisassembleMode disassembleMode) : base(DisassembleArchitecture.X86,
        disassembleMode)
    {
    }

    private protected override X86Instruction CreateInstruction(NativeInstructionHandle hInstruction)
    {
        return X86Instruction.Create(this, hInstruction);
    }
}
