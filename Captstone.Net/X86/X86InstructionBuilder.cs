namespace Gee.External.Capstone.X86;

/// <summary>
///     X86 Instruction Builder.
/// </summary>
internal sealed class X86InstructionBuilder : InstructionBuilder<X86InstructionDetail, X86DisassembleMode,
    X86InstructionGroup, X86InstructionGroupId, X86Instruction, X86InstructionId, X86Register, X86RegisterId>
{
    /// <summary>
    ///     Create an X86 Instruction.
    /// </summary>
    internal X86Instruction Create()
    {
        return new X86Instruction(this);
    }

    private protected override X86InstructionDetail CreateDetails(CapstoneDisassembler disassembler,
        NativeInstructionHandle hInstruction)
    {
        return X86InstructionDetail.Create(disassembler, hInstruction);
    }

    private protected override X86DisassembleMode CreateDisassembleMode(NativeDisassembleMode nativeDisassembleMode)
    {
        return (X86DisassembleMode) nativeDisassembleMode;
    }

    private protected override X86InstructionId CreateId(int id)
    {
        return (X86InstructionId) id;
    }
}
