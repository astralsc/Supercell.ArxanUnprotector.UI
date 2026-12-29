namespace Gee.External.Capstone.X86;

using System.Runtime.InteropServices;

/// <summary>
///     Native X86 Instruction Detail.
/// </summary>
[StructLayout(LayoutKind.Explicit, Size = 464)]
internal struct NativeX86InstructionDetail
{
    /// <summary>
    ///     Instruction's Operands' Count.
    /// </summary>
    [FieldOffset(64)] public byte OperandCount;

    /// <summary>
    ///     Instruction's Operands.
    /// </summary>
    [FieldOffset(72)] public Array8<NativeX86Operand> Operands;
}
