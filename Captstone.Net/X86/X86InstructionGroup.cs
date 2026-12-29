namespace Gee.External.Capstone.X86;

/// <summary>
///     X86 Instruction Group.
/// </summary>
public sealed class X86InstructionGroup : InstructionGroup<X86InstructionGroupId>
{
    /// <summary>
    ///     Create an X86 Instruction Group.
    /// </summary>
    internal X86InstructionGroup(X86InstructionGroupId id, string name) : base(id, name)
    {
    }

    /// <summary>
    ///     Create an X86 Instruction Group.
    /// </summary>
    internal static X86InstructionGroup Create(CapstoneDisassembler disassembler, X86InstructionGroupId id)
    {
        if (!Cache.Groups.TryGetValue(id, out X86InstructionGroup @object))
        {
            string name = NativeCapstone.GetInstructionGroupName(disassembler.Handle, (int) id);
            @object = new X86InstructionGroup(id, name);
            Cache.Groups.Add(id, @object);
        }

        return @object;
    }

    private static class Cache
    {
        [ThreadStatic] private static Dictionary<X86InstructionGroupId, X86InstructionGroup> _groups;

        public static Dictionary<X86InstructionGroupId, X86InstructionGroup> Groups
        {
            get
            {
                return _groups ??= new Dictionary<X86InstructionGroupId, X86InstructionGroup>();
            }
        }
    }
}
