namespace Gee.External.Capstone.X86;

/// <summary>
///     X86 Instruction.
/// </summary>
public sealed class X86Instruction : Instruction<X86Instruction, X86InstructionDetail, X86DisassembleMode,
    X86InstructionGroup, X86InstructionGroupId, X86InstructionId, X86Register, X86RegisterId>
{
    /// <summary>
    ///     Create an X86 Instruction.
    /// </summary>
    internal X86Instruction(X86InstructionBuilder builder) : base(builder)
    {
    }

    /// <summary>
    ///     Create an X86 Instruction.
    /// </summary>
    internal static X86Instruction Create(CapstoneDisassembler disassembler, NativeInstructionHandle hInstruction)
    {
        X86InstructionBuilder builder = new X86InstructionBuilder();
        builder.Build(disassembler, hInstruction);

        return builder.Create();
    }
}
