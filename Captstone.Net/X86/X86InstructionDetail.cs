namespace Gee.External.Capstone.X86;

/// <summary>
///     X86 Instruction Detail.
/// </summary>
public sealed class X86InstructionDetail : InstructionDetail<X86InstructionDetail, X86DisassembleMode,
    X86InstructionGroup, X86InstructionGroupId, X86Instruction, X86InstructionId, X86Register, X86RegisterId>
{
    /// <summary>
    ///     Create an X86 Instruction Detail.
    /// </summary>
    internal X86InstructionDetail(X86InstructionDetailBuilder builder) : base(builder)
    {
        Operands = builder.Operands;
    }

    /// <summary>
    ///     Get Instruction's Operands.
    /// </summary>
    public X86Operand[] Operands { get; }

    /// <summary>
    ///     Create an X86 Instruction Detail.
    /// </summary>
    internal static X86InstructionDetail Create(CapstoneDisassembler disassembler, NativeInstructionHandle hInstruction)
    {
        X86InstructionDetailBuilder builder = new X86InstructionDetailBuilder();
        builder.Build(disassembler, hInstruction);

        return builder.Create();
    }
}
