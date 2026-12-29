namespace Gee.External.Capstone.X86;

/// <summary>
///     X86 Instruction Detail Builder.
/// </summary>
internal sealed class X86InstructionDetailBuilder : InstructionDetailBuilder<X86InstructionDetail, X86DisassembleMode,
    X86InstructionGroup, X86InstructionGroupId, X86Instruction, X86InstructionId, X86Register, X86RegisterId>
{
    /// <summary>
    ///     Get and Set Instruction's Operands.
    /// </summary>
    internal X86Operand[] Operands { get; private set; }

    /// <summary>
    ///     Build an Instruction Detail.
    /// </summary>
    internal override void Build(CapstoneDisassembler disassembler, NativeInstructionHandle hInstruction)
    {
        base.Build(disassembler, hInstruction);
        NativeX86InstructionDetail nativeInstructionDetail =
            NativeCapstone.GetInstructionDetail<NativeX86InstructionDetail>(hInstruction).GetValueOrDefault();

        Operands = X86Operand.Create(disassembler, ref nativeInstructionDetail);
    }

    /// <summary>
    ///     Create an X86 Instruction Detail.
    /// </summary>
    internal X86InstructionDetail Create()
    {
        return new X86InstructionDetail(this);
    }

    private protected override X86DisassembleMode CreateDisassembleMode(NativeDisassembleMode nativeDisassembleMode)
    {
        return (X86DisassembleMode) nativeDisassembleMode;
    }

    private protected override X86InstructionGroup CreateInstructionGroup(CapstoneDisassembler disassembler,
        byte instructionGroupId)
    {
        return X86InstructionGroup.Create(disassembler, (X86InstructionGroupId) instructionGroupId);
    }

    private protected override X86Register CreateRegister(CapstoneDisassembler disassembler, short registerId)
    {
        return X86Register.TryCreate(disassembler, (X86RegisterId) registerId);
    }
}
