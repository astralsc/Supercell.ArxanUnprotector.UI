namespace Gee.External.Capstone.X86;

using System.Runtime.InteropServices;

/// <summary>
///     Native X86 Memory Operand Value.
/// </summary>
[StructLayout(LayoutKind.Explicit, Size = 24)]
internal struct NativeX86MemoryOperandValue
{
    /// <summary>
    ///     Segment Register.
    /// </summary>
    [FieldOffset(0)] public X86RegisterId Segment;

    /// <summary>
    ///     Base Register.
    /// </summary>
    [FieldOffset(4)] public X86RegisterId Base;

    /// <summary>
    ///     Index Register.
    /// </summary>
    [FieldOffset(8)] public X86RegisterId Index;

    /// <summary>
    ///     Index Register's Scale.
    /// </summary>
    [FieldOffset(12)] public int Scale;

    /// <summary>
    ///     Displacement Value.
    /// </summary>
    [FieldOffset(16)] public long Displacement;
}
