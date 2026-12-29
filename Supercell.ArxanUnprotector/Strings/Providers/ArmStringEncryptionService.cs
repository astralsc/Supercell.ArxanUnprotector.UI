namespace Supercell.ArxanUnprotector.Strings.Providers;

using Supercell.ArxanUnprotector.Disassembler;
using Supercell.ArxanUnprotector.Ranges;
using Gee.External.Capstone.Arm;

public class ArmStringEncryptionService : IStringEncryptionService
{
    private RangeTable _table;
    private EncryptedStringKey? _key;

    public Library Library { get; set; }

    public RangeTable FindStringTable()
    {
        if (_table != null || EnsurePair())
            return _table;

        throw new NotSupportedException("Could not find String table.");
    }

    public EncryptedStringKey FindKey()
    {
        if (_key.HasValue || EnsurePair())
            return _key.Value;

        throw new NotSupportedException("Could not find String key.");
    }

    public void Compute(Span<byte> bytes)
    {
        Span<byte> key = Library.EncryptedStringKey.Content;

        for (int i = 0; i < bytes.Length; i++)
        {
            bytes[i] ^= key[i % 128];
        }
    }

    private bool EnsurePair()
    {
        if (_table != null && _key.HasValue)
            return true;

        List<int> initFunctions = Library.InitFunctions?.Where(a => a != 0).Distinct().Take(16).ToList();
        if (initFunctions == null || initFunctions.Count == 0)
            return false;

        foreach (int initAddress in initFunctions)
        {
            uint rawAddress = unchecked((uint) initAddress);
            bool thumb = (rawAddress & 1u) != 0;
            long startLong = thumb ? (rawAddress & ~1u) : rawAddress;

            if (startLong <= 0 || startLong >= Library.MemorySize)
                continue;

            int start = (int) startLong;
            int length = Math.Min(0x10000, Library.MemorySize - start);
            if (length < 16)
                continue;

            byte[] code = Library.Take(start, length).ToArray();
            (List<uint> candidates, List<uint> keyHints) = CollectCandidates(code, start, thumb);

            if (StringEncryptionPairFinder.TryFindPair(Library, candidates, keyHints, out RangeTable table, out EncryptedStringKey key))
            {
                _table = table;
                _key = key;
                return true;
            }
        }

        return false;
    }

    private (List<uint> Candidates, List<uint> KeyHints) CollectCandidates(byte[] code, int start, bool thumb)
    {
        var candidates = new List<uint>();
        var keyHints = new List<uint>();
        var regs = new Dictionary<ArmRegisterId, uint>();
        var maskedRegs = new HashSet<ArmRegisterId>();
        var keyPtrRegs = new Dictionary<ArmRegisterId, uint>();
        var stack = new Dictionary<int, uint>();

        using var disassembler = new ArmDisassembler(true);

        foreach (ArmInstruction instruction in disassembler.Iterate(code, start, thumb))
        {
            if (!instruction.HasDetails || instruction.IsSkippedData)
                continue;

            ArmOperand[] ops = instruction.Details.Operands;
            if (ops == null || ops.Length == 0)
                continue;

            ArmInstructionId id = instruction.Id;
            long addr = instruction.Address;
            int size = instruction.Bytes.Length;
            long pcAligned = thumb ? ((addr + 4) & ~3L) : (addr + 8);
            long pcAdd = thumb ? (size == 2 ? addr + 4 : pcAligned) : addr + 8;

            bool handled = true;

            if (id is ArmInstructionId.ARM_INS_LDR or ArmInstructionId.ARM_INS_LDRB or ArmInstructionId.ARM_INS_LDRH
                or ArmInstructionId.ARM_INS_LDRSB or ArmInstructionId.ARM_INS_LDRSH or ArmInstructionId.ARM_INS_LDRBT
                or ArmInstructionId.ARM_INS_LDRSBT or ArmInstructionId.ARM_INS_LDRHT or ArmInstructionId.ARM_INS_LDRSHT
                && ops.Length == 2 && ops[0].Type == ArmOperandType.Register && ops[1].Type == ArmOperandType.Memory)
            {
                ArmMemoryOperandValue mem = ops[1].Memory;
                ArmRegisterId dest = ops[0].Register.Id;
                ArmRegisterId baseReg = mem.Base?.Id ?? ArmRegisterId.Invalid;
                ArmRegisterId indexReg = mem.Index?.Id ?? ArmRegisterId.Invalid;
                long disp = mem.Displacement;
                bool isByte = id is ArmInstructionId.ARM_INS_LDRB or ArmInstructionId.ARM_INS_LDRSB
                    or ArmInstructionId.ARM_INS_LDRBT or ArmInstructionId.ARM_INS_LDRSBT;

                if (baseReg == ArmRegisterId.ARM_REG_PC && indexReg == ArmRegisterId.Invalid)
                {
                    uint literalAddress = unchecked((uint) (pcAligned + disp));
                    if (!isByte && StringEncryptionPairFinder.TryReadUInt32(Library, literalAddress, out uint value))
                    {
                        SetReg(regs, maskedRegs, keyPtrRegs, dest, value);
                        candidates.Add(value);
                    }
                    else
                    {
                        SetReg(regs, maskedRegs, keyPtrRegs, dest, null);
                    }
                }
                else if (baseReg == ArmRegisterId.ARM_REG_SP && indexReg == ArmRegisterId.Invalid)
                {
                    int key = (int) disp;
                    SetReg(regs, maskedRegs, keyPtrRegs, dest, stack.TryGetValue(key, out uint value) ? value : (uint?) null);
                }
                else if (baseReg != ArmRegisterId.Invalid)
                {
                    if (regs.TryGetValue(baseReg, out uint baseValue))
                    {
                        uint ea = unchecked((uint) (baseValue + disp));
                        candidates.Add(ea);

                        if (id == ArmInstructionId.ARM_INS_LDRB)
                        {
                            if (indexReg != ArmRegisterId.Invalid && maskedRegs.Contains(indexReg))
                                keyHints.Add(ea);
                            else if (indexReg == ArmRegisterId.Invalid && disp == 0 &&
                                     keyPtrRegs.TryGetValue(baseReg, out uint keyBase))
                                keyHints.Add(keyBase);
                        }

                        bool indexKnownZero = indexReg == ArmRegisterId.Invalid ||
                                              (regs.TryGetValue(indexReg, out uint indexValue) && indexValue == 0);
                        if (!isByte && indexKnownZero &&
                            StringEncryptionPairFinder.TryReadUInt32(Library, ea, out uint value))
                        {
                            SetReg(regs, maskedRegs, keyPtrRegs, dest, value);
                            candidates.Add(value);
                        }
                        else
                        {
                            SetReg(regs, maskedRegs, keyPtrRegs, dest, null);
                        }
                    }
                    else
                    {
                        SetReg(regs, maskedRegs, keyPtrRegs, dest, null);
                    }
                }
                else
                {
                    SetReg(regs, maskedRegs, keyPtrRegs, dest, null);
                }
            }
            else if (id == ArmInstructionId.ARM_INS_STR && ops.Length == 2 && ops[1].Type == ArmOperandType.Memory)
            {
                ArmMemoryOperandValue mem = ops[1].Memory;
                ArmRegisterId baseReg = mem.Base?.Id ?? ArmRegisterId.Invalid;
                ArmRegisterId indexReg = mem.Index?.Id ?? ArmRegisterId.Invalid;

                if (baseReg == ArmRegisterId.ARM_REG_SP && indexReg == ArmRegisterId.Invalid &&
                    ops[0].Type == ArmOperandType.Register)
                {
                    int key = (int) mem.Displacement;
                    ArmRegisterId src = ops[0].Register.Id;
                    if (regs.TryGetValue(src, out uint value))
                        stack[key] = value;
                    else
                        stack.Remove(key);
                }
            }
            else if (id == ArmInstructionId.ARM_INS_AND && ops.Length is 2 or 3 &&
                     ops[0].Type == ArmOperandType.Register &&
                     ops[^1].Type == ArmOperandType.Immediate && ops[^1].Immediate == 0x7f)
            {
                ArmRegisterId dest = ops[0].Register.Id;
                SetReg(regs, maskedRegs, keyPtrRegs, dest, null);
                if (dest != ArmRegisterId.ARM_REG_SP && dest != ArmRegisterId.Invalid)
                    maskedRegs.Add(dest);
            }
            else if (id == ArmInstructionId.ARM_INS_MOV && ops.Length == 2 && ops[0].Type == ArmOperandType.Register)
            {
                ArmRegisterId dest = ops[0].Register.Id;
                if (ops[1].Type == ArmOperandType.Immediate)
                {
                    uint value = unchecked((uint) ops[1].Immediate);
                    SetReg(regs, maskedRegs, keyPtrRegs, dest, value);
                    candidates.Add(value);
                }
                else if (ops[1].Type == ArmOperandType.Register)
                {
                    ArmRegisterId src = ops[1].Register.Id;
                    bool srcMasked = maskedRegs.Contains(src);
                    SetReg(regs, maskedRegs, keyPtrRegs, dest,
                        GetReg(regs, src, pcAdd));
                    if (srcMasked && dest != ArmRegisterId.ARM_REG_SP && dest != ArmRegisterId.Invalid)
                        maskedRegs.Add(dest);
                }
                else
                {
                    SetReg(regs, maskedRegs, keyPtrRegs, dest, null);
                }
            }
            else if (id == ArmInstructionId.ARM_INS_MOVW && ops.Length == 2 && ops[0].Type == ArmOperandType.Register &&
                     ops[1].Type == ArmOperandType.Immediate)
            {
                SetReg(regs, maskedRegs, keyPtrRegs, ops[0].Register.Id, (uint) (ops[1].Immediate & 0xffff));
            }
            else if (id == ArmInstructionId.ARM_INS_MOVT && ops.Length == 2 && ops[0].Type == ArmOperandType.Register &&
                     ops[1].Type == ArmOperandType.Immediate)
            {
                ArmRegisterId dest = ops[0].Register.Id;
                uint hi = (uint) (ops[1].Immediate & 0xffff) << 16;
                bool known = regs.TryGetValue(dest, out uint cur);
                uint combined = ((known ? cur & 0xffffu : 0u) | hi);
                SetReg(regs, maskedRegs, keyPtrRegs, dest, combined);
                if (known)
                    candidates.Add(combined);
            }
            else if (id is ArmInstructionId.ARM_INS_ADR or ArmInstructionId.ARM_INS_ADD or ArmInstructionId.ARM_INS_ADDW
                or ArmInstructionId.ARM_INS_SUB or ArmInstructionId.ARM_INS_SUBW
                && ops.Length is 2 or 3 && ops[0].Type == ArmOperandType.Register)
            {
                ArmRegisterId dest = ops[0].Register.Id;
                ArmOperand aOp = ops.Length == 2 ? ops[0] : ops[1];
                ArmOperand bOp = ops.Length == 2 ? ops[1] : ops[2];
                bool isSub = id is ArmInstructionId.ARM_INS_SUB or ArmInstructionId.ARM_INS_SUBW;
                uint? keyPtrBase = null;

                if (!isSub && ops.Length == 3 &&
                    ops[1].Type == ArmOperandType.Register && ops[2].Type == ArmOperandType.Register)
                {
                    ArmRegisterId r1 = ops[1].Register.Id;
                    ArmRegisterId r2 = ops[2].Register.Id;
                    if (maskedRegs.Contains(r2) && regs.TryGetValue(r1, out uint ptrBase1))
                        keyPtrBase = ptrBase1;
                    else if (maskedRegs.Contains(r1) && regs.TryGetValue(r2, out uint ptrBase2))
                        keyPtrBase = ptrBase2;
                }

                uint? aVal = aOp.Type == ArmOperandType.Register ? GetReg(regs, aOp.Register.Id, pcAdd) : null;

                if (ops.Length == 3 && ops[1].Type == ArmOperandType.Register &&
                    ops[1].Register.Id == ArmRegisterId.ARM_REG_PC)
                {
                    if (thumb && bOp.Type == ArmOperandType.Immediate)
                        aVal = (uint) pcAligned;
                    else if (!thumb)
                        aVal = (uint) (addr + 8);
                    else
                        aVal = (uint) pcAdd;
                }

                uint? bVal = null;
                if (bOp.Type == ArmOperandType.Immediate)
                    bVal = unchecked((uint) bOp.Immediate);
                else if (bOp.Type == ArmOperandType.Register)
                    bVal = GetReg(regs, bOp.Register.Id, pcAdd);

                if (aVal.HasValue && bVal.HasValue)
                {
                    uint value = isSub ? unchecked(aVal.Value - bVal.Value) : unchecked(aVal.Value + bVal.Value);
                    SetReg(regs, maskedRegs, keyPtrRegs, dest, value);
                    if (dest != ArmRegisterId.ARM_REG_SP)
                        candidates.Add(value);
                }
                else
                {
                    SetReg(regs, maskedRegs, keyPtrRegs, dest, null);
                }

                if (keyPtrBase.HasValue && dest != ArmRegisterId.ARM_REG_SP && dest != ArmRegisterId.Invalid)
                    keyPtrRegs[dest] = keyPtrBase.Value;
            }
            else if (id == ArmInstructionId.ARM_INS_POP)
            {
                foreach (ArmOperand op in ops)
                {
                    if (op.Type == ArmOperandType.Register)
                        SetReg(regs, maskedRegs, keyPtrRegs, op.Register.Id, null);
                }
            }
            else
            {
                handled = false;
            }

            if (!handled)
            {
                string mnem = instruction.Mnemonic ?? string.Empty;
                bool nonWrite = mnem.StartsWith("cmp", StringComparison.Ordinal) ||
                                mnem.StartsWith("cmn", StringComparison.Ordinal) ||
                                mnem.StartsWith("tst", StringComparison.Ordinal) ||
                                mnem.StartsWith("teq", StringComparison.Ordinal) ||
                                mnem.StartsWith("str", StringComparison.Ordinal) ||
                                mnem.StartsWith("push", StringComparison.Ordinal) ||
                                mnem.StartsWith("b", StringComparison.Ordinal) ||
                                mnem.StartsWith("nop", StringComparison.Ordinal) ||
                                mnem.StartsWith("dmb", StringComparison.Ordinal) ||
                                mnem.StartsWith("dsb", StringComparison.Ordinal) ||
                                mnem.StartsWith("isb", StringComparison.Ordinal) ||
                                mnem.StartsWith("clrex", StringComparison.Ordinal) ||
                                mnem.StartsWith("it", StringComparison.Ordinal);

                if (!nonWrite && ops[0].Type == ArmOperandType.Register)
                    SetReg(regs, maskedRegs, keyPtrRegs, ops[0].Register.Id, null);
            }
        }

        return (candidates, keyHints);
    }

    private static void SetReg(
        Dictionary<ArmRegisterId, uint> regs,
        HashSet<ArmRegisterId> maskedRegs,
        Dictionary<ArmRegisterId, uint> keyPtrRegs,
        ArmRegisterId reg,
        uint? value)
    {
        maskedRegs.Remove(reg);
        keyPtrRegs.Remove(reg);
        SetReg(regs, reg, value);
    }

    private static void SetReg(Dictionary<ArmRegisterId, uint> regs, ArmRegisterId reg, uint? value)
    {
        if (reg == ArmRegisterId.ARM_REG_SP || reg == ArmRegisterId.Invalid)
            return;

        if (value.HasValue)
            regs[reg] = value.Value;
        else
            regs.Remove(reg);
    }

    private static uint? GetReg(Dictionary<ArmRegisterId, uint> regs, ArmRegisterId reg, long pcAdd)
    {
        if (reg == ArmRegisterId.ARM_REG_PC)
            return (uint) pcAdd;

        return regs.TryGetValue(reg, out uint value) ? value : (uint?) null;
    }
}
