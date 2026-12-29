namespace Gee.External.Capstone.X86;

/// <summary>
///     X86 Operand.
/// </summary>
public sealed class X86Operand
{
    private readonly X86MemoryOperandValue _memory;
    private readonly long _immediate;
    private readonly X86Register _register;

    /// <summary>
    ///     Create an X86 Operand.
    /// </summary>
    internal X86Operand(CapstoneDisassembler disassembler, ref NativeX86Operand nativeOperand)
    {
        Type = nativeOperand.Type;
        Size = nativeOperand.Size;
        AccessType = !CapstoneDisassembler.IsDietModeEnabled ? nativeOperand.AccessType : OperandAccessType.Invalid;

        switch (Type)
        {
            case X86OperandType.Register:
                _register = X86Register.TryCreate(disassembler, (X86RegisterId) nativeOperand.Value.Register);
                break;
            case X86OperandType.Immediate:
                _immediate = nativeOperand.Value.Immediate;
                break;
            case X86OperandType.Memory:
                _memory = new X86MemoryOperandValue(disassembler, ref nativeOperand.Value.Memory);
                break;
        }
    }

    /// <summary>
    ///     Get Operand's Type.
    /// </summary>
    public X86OperandType Type { get; }

    /// <summary>
    ///     Get Operand's Size in Bytes.
    /// </summary>
    public byte Size { get; }

    /// <summary>
    ///     Get Operand's Access Type.
    /// </summary>
    public OperandAccessType AccessType { get; }

    /// <summary>
    ///     Get Register Value.
    /// </summary>
    public X86Register Register
    {
        get
        {
            if (Type != X86OperandType.Register)
                throw new InvalidOperationException($"A value (Register) is invalid when the type is ({Type}).");
            return _register;
        }
    }

    /// <summary>
    ///     Get Immediate Value.
    /// </summary>
    public long Immediate
    {
        get
        {
            if (Type != X86OperandType.Immediate)
                throw new InvalidOperationException($"A value (Immediate) is invalid when the type is ({Type}).");
            return _immediate;
        }
    }

    /// <summary>
    ///     Get Memory Value.
    /// </summary>
    public X86MemoryOperandValue Memory
    {
        get
        {
            if (Type != X86OperandType.Memory)
                throw new InvalidOperationException($"A value (Memory) is invalid when the type is ({Type}).");
            return _memory;
        }
    }

    /// <summary>
    ///     Create X86 Operands.
    /// </summary>
    internal static X86Operand[] Create(CapstoneDisassembler disassembler, ref NativeX86InstructionDetail nativeInstructionDetail)
    {
        X86Operand[] operands = new X86Operand[nativeInstructionDetail.OperandCount];

        for (int i = 0; i < operands.Length; i++)
        {
            operands[i] = new X86Operand(disassembler, ref nativeInstructionDetail.Operands.GetReference(i));
        }

        return operands;
    }
}
