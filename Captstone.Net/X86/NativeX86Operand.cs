namespace Gee.External.Capstone.X86;

using System.Runtime.InteropServices;

/// <summary>
///     Native X86 Operand.
/// </summary>
[StructLayout(LayoutKind.Explicit, Size = 48)]
internal struct NativeX86Operand
{
    /// <summary>
    ///     Operand's Type.
    /// </summary>
    [FieldOffset(0)] public X86OperandType Type;

    /// <summary>
    ///     Operand's Value.
    /// </summary>
    [FieldOffset(8)] public NativeX86OperandValue Value;

    /// <summary>
    ///     Operand's Size in Bytes.
    /// </summary>
    [FieldOffset(32)] public byte Size;

    /// <summary>
    ///     Operand's Access Type.
    /// </summary>
    [FieldOffset(33)] public OperandAccessType AccessType;
}
