namespace Gee.External.Capstone.X86;

/// <summary>
///     X86 Register.
/// </summary>
public sealed class X86Register : Register<X86RegisterId>
{
    /// <summary>
    ///     Create an X86 Register.
    /// </summary>
    internal X86Register(X86RegisterId id, string name) : base(id, name)
    {
    }

    /// <summary>
    ///     Create an X86 Register.
    /// </summary>
    internal static X86Register TryCreate(CapstoneDisassembler disassembler, X86RegisterId id)
    {
        X86Register @object = null;

        if (id != X86RegisterId.Invalid)
        {
            if (!Cache.Registers.TryGetValue(id, out @object))
            {
                string name = NativeCapstone.GetRegisterName(disassembler.Handle, (int) id);
                @object = new X86Register(id, name);
                Cache.Registers.Add(id, @object);
            }
        }

        return @object;
    }

    private static class Cache
    {
        [ThreadStatic] private static Dictionary<X86RegisterId, X86Register> _registers;

        public static Dictionary<X86RegisterId, X86Register> Registers
        {
            get
            {
                return _registers ??= new Dictionary<X86RegisterId, X86Register>();
            }
        }
    }
}
