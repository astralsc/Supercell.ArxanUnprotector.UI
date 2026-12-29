namespace Gee.External.Capstone.X86;

using System.Runtime.InteropServices;

/// <summary>
///     Native X86 Operand Value.
/// </summary>
[StructLayout(LayoutKind.Explicit, Size = 24)]
internal struct NativeX86OperandValue
{
    /// <summary>
    ///     Register Value.
    /// </summary>
    [FieldOffset(0)] public int Register;

    /// <summary>
    ///     Immediate Value.
    /// </summary>
    [FieldOffset(0)] public long Immediate;

    /// <summary>
    ///     Floating Point Value.
    /// </summary>
    [FieldOffset(0)] public double FloatingPoint;

    /// <summary>
    ///     Memory Value.
    /// </summary>
    [FieldOffset(0)] public NativeX86MemoryOperandValue Memory;
}
