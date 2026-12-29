namespace Gee.External.Capstone.X86;

/// <summary>
///     X86 Memory Operand Value.
/// </summary>
public sealed class X86MemoryOperandValue
{
    /// <summary>
    ///     Create an X86 Memory Operand Value.
    /// </summary>
    internal X86MemoryOperandValue(CapstoneDisassembler disassembler, ref NativeX86MemoryOperandValue nativeMemoryOperandValue)
    {
        Segment = X86Register.TryCreate(disassembler, nativeMemoryOperandValue.Segment);
        Base = X86Register.TryCreate(disassembler, nativeMemoryOperandValue.Base);
        Index = X86Register.TryCreate(disassembler, nativeMemoryOperandValue.Index);
        Scale = nativeMemoryOperandValue.Scale;
        Displacement = nativeMemoryOperandValue.Displacement;
    }

    /// <summary>
    ///     Get Segment Register.
    /// </summary>
    public X86Register Segment { get; }

    /// <summary>
    ///     Get Base Register.
    /// </summary>
    public X86Register Base { get; }

    /// <summary>
    ///     Get Index Register.
    /// </summary>
    public X86Register Index { get; }

    /// <summary>
    ///     Get Scale.
    /// </summary>
    public int Scale { get; }

    /// <summary>
    ///     Get Displacement Value.
    /// </summary>
    public long Displacement { get; }
}
