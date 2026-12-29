namespace Gee.External.Capstone.X86;

/// <summary>
///     X86 Operand Type.
/// </summary>
public enum X86OperandType
{
    /// <summary>
    ///     Indicates an invalid, or an uninitialized, operand type.
    /// </summary>
    Invalid = 0,

    /// <summary>
    ///     Indicates a register operand.
    /// </summary>
    Register = 1,

    /// <summary>
    ///     Indicates an immediate operand.
    /// </summary>
    Immediate = 2,

    /// <summary>
    ///     Indicates a memory operand.
    /// </summary>
    Memory = 3
}
