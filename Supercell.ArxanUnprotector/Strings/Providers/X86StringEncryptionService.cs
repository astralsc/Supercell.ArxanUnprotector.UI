namespace Supercell.ArxanUnprotector.Strings.Providers;

using Supercell.ArxanUnprotector.Disassembler;
using Supercell.ArxanUnprotector.Ranges;
using Gee.External.Capstone.X86;

public class X86StringEncryptionService : IStringEncryptionService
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
            long startLong = unchecked((uint) initAddress);
            if (startLong <= 0 || startLong >= Library.MemorySize)
                continue;

            int start = (int) startLong;
            int length = Math.Min(0x10000, Library.MemorySize - start);
            if (length < 16)
                continue;

            byte[] code = Library.Take(start, length).ToArray();
            (List<uint> candidates, List<uint> keyHints) = CollectCandidates(code, start);

            if (StringEncryptionPairFinder.TryFindPair(Library, candidates, keyHints, out RangeTable table, out EncryptedStringKey key))
            {
                _table = table;
                _key = key;
                return true;
            }
        }

        return false;
    }

    private (List<uint> Candidates, List<uint> KeyHints) CollectCandidates(byte[] code, int start)
    {
        var candidates = new List<uint>();
        var keyHints = new List<uint>();
        var regs = new Dictionary<X86RegisterId, uint>();
        var maskedRegs = new HashSet<X86RegisterId>();
        var keyPtrRegs = new Dictionary<X86RegisterId, uint>();
        var stack = new Dictionary<long, uint>();
        var pendingPops = new Dictionary<X86RegisterId, uint>();

        using var disassembler = new X86Disassembler(true);

        List<X86Instruction> instructions = disassembler.Iterate(code, start)
            .Where(i => !i.IsSkippedData && i.HasDetails)
            .ToList();

        for (int i = 0; i < instructions.Count; i++)
        {
            X86Instruction instruction = instructions[i];
            X86InstructionId id = instruction.Id;
            X86Operand[] ops = instruction.Details.Operands;
            long nextAddress = instruction.Address + instruction.Bytes.Length;

            if (id == X86InstructionId.X86_INS_CALL && ops.Length > 0 &&
                ops[0].Type == X86OperandType.Immediate && ops[0].Immediate == nextAddress)
            {
                int limit = Math.Min(i + 4, instructions.Count);
                for (int k = i + 1; k < limit; k++)
                {
                    X86Instruction nextInstruction = instructions[k];
                    if (nextInstruction.Id == X86InstructionId.X86_INS_POP &&
                        nextInstruction.Details.Operands.Length > 0 &&
                        nextInstruction.Details.Operands[0].Type == X86OperandType.Register)
                    {
                        X86RegisterId popped = NormalizeRegister(nextInstruction.Details.Operands[0].Register.Id);
                        if (popped != X86RegisterId.X86_REG_INVALID)
                            pendingPops[popped] = (uint) nextAddress;
                        break;
                    }
                }
            }

            if (id == X86InstructionId.X86_INS_POP && ops.Length > 0 && ops[0].Type == X86OperandType.Register)
            {
                X86RegisterId dest = NormalizeRegister(ops[0].Register.Id);
                if (dest != X86RegisterId.X86_REG_INVALID)
                {
                    if (pendingPops.TryGetValue(dest, out uint returnAddress))
                    {
                        pendingPops.Remove(dest);
                        SetReg(regs, maskedRegs, keyPtrRegs, dest, returnAddress);
                        candidates.Add(returnAddress);
                    }
                    else
                    {
                        SetReg(regs, maskedRegs, keyPtrRegs, dest, null);
                    }
                }

                continue;
            }

            if (id == X86InstructionId.X86_INS_MOV && ops.Length == 2 &&
                ops[0].Type == X86OperandType.Register && ops[1].Type == X86OperandType.Memory)
            {
                X86RegisterId dest = NormalizeRegister(ops[0].Register.Id);
                X86MemoryOperandValue mem = ops[1].Memory;
                X86RegisterId baseReg = NormalizeRegister(mem.Base?.Id ?? X86RegisterId.Invalid);
                X86RegisterId indexReg = NormalizeRegister(mem.Index?.Id ?? X86RegisterId.Invalid);
                long disp = mem.Displacement;
                bool indexIsMasked = indexReg != X86RegisterId.X86_REG_INVALID && maskedRegs.Contains(indexReg);

                if (baseReg == X86RegisterId.X86_REG_EBP && indexReg == X86RegisterId.X86_REG_INVALID)
                {
                    SetReg(regs, maskedRegs, keyPtrRegs, dest, stack.TryGetValue(disp, out uint value) ? value : (uint?) null);
                }
                else if (baseReg != X86RegisterId.X86_REG_INVALID && regs.TryGetValue(baseReg, out uint baseValue))
                {
                    uint baseV = unchecked((uint) (baseValue + disp));
                    candidates.Add(baseV);

                    if (indexIsMasked)
                        keyHints.Add(baseV);
                    else if (indexReg == X86RegisterId.X86_REG_INVALID && disp == 0 &&
                             keyPtrRegs.TryGetValue(baseReg, out uint keyBase))
                        keyHints.Add(keyBase);

                    bool hasIndex = indexReg != X86RegisterId.X86_REG_INVALID;
                    bool indexSmall = !hasIndex || (regs.TryGetValue(indexReg, out uint indexValue) && indexValue < 64);
                    if (indexSmall)
                    {
                        long indexTerm = hasIndex ? (long) regs[indexReg] * mem.Scale : 0L;
                        uint ea = unchecked((uint) (baseV + indexTerm));
                        if (ops[1].Size == 4 && StringEncryptionPairFinder.TryReadUInt32(Library, ea, out uint value))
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
                else if (indexReg != X86RegisterId.X86_REG_INVALID && baseReg == X86RegisterId.X86_REG_INVALID &&
                         regs.TryGetValue(indexReg, out uint indexValue))
                {
                    uint ea = unchecked((uint) (disp + (long) indexValue * mem.Scale));
                    candidates.Add(ea);
                    if (ops[1].Size == 4 && StringEncryptionPairFinder.TryReadUInt32(Library, ea, out uint value))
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
            else if (id == X86InstructionId.X86_INS_MOV && ops.Length == 2 &&
                     ops[0].Type == X86OperandType.Memory && ops[1].Type == X86OperandType.Register)
            {
                X86MemoryOperandValue mem = ops[0].Memory;
                X86RegisterId baseReg = NormalizeRegister(mem.Base?.Id ?? X86RegisterId.Invalid);
                X86RegisterId indexReg = NormalizeRegister(mem.Index?.Id ?? X86RegisterId.Invalid);
                X86RegisterId src = NormalizeRegister(ops[1].Register.Id);

                if (baseReg == X86RegisterId.X86_REG_EBP && indexReg == X86RegisterId.X86_REG_INVALID)
                {
                    if (src != X86RegisterId.X86_REG_INVALID && regs.TryGetValue(src, out uint value))
                        stack[mem.Displacement] = value;
                    else
                        stack.Remove(mem.Displacement);
                }
            }
            else if (id is X86InstructionId.X86_INS_LEA or X86InstructionId.X86_INS_MOVZX or X86InstructionId.X86_INS_MOVSX
                && ops.Length == 2 && ops[0].Type == X86OperandType.Register && ops[1].Type == X86OperandType.Memory)
            {
                X86RegisterId dest = NormalizeRegister(ops[0].Register.Id);
                X86MemoryOperandValue mem = ops[1].Memory;
                X86RegisterId baseReg = NormalizeRegister(mem.Base?.Id ?? X86RegisterId.Invalid);
                X86RegisterId indexReg = NormalizeRegister(mem.Index?.Id ?? X86RegisterId.Invalid);
                long disp = mem.Displacement;
                bool indexIsMasked = indexReg != X86RegisterId.X86_REG_INVALID && maskedRegs.Contains(indexReg);
                uint? newKeyPtr = null;

                if (baseReg != X86RegisterId.X86_REG_INVALID && regs.TryGetValue(baseReg, out uint baseValue))
                {
                    uint baseV = unchecked((uint) (baseValue + disp));
                    if (baseReg != X86RegisterId.X86_REG_EBP)
                        candidates.Add(baseV);

                    if (indexIsMasked)
                    {
                        if (id is X86InstructionId.X86_INS_MOVZX or X86InstructionId.X86_INS_MOVSX)
                            keyHints.Add(baseV);
                        else if (id == X86InstructionId.X86_INS_LEA && mem.Scale == 1)
                            newKeyPtr = baseV;
                    }
                    else if (indexReg == X86RegisterId.X86_REG_INVALID && disp == 0 &&
                             id is X86InstructionId.X86_INS_MOVZX or X86InstructionId.X86_INS_MOVSX &&
                             keyPtrRegs.TryGetValue(baseReg, out uint knownKeyBase))
                    {
                        keyHints.Add(knownKeyBase);
                    }

                    if (id == X86InstructionId.X86_INS_LEA)
                    {
                        if (baseReg == X86RegisterId.X86_REG_EBP)
                        {
                            SetReg(regs, maskedRegs, keyPtrRegs, dest, null);
                        }
                        else if (indexReg == X86RegisterId.X86_REG_INVALID)
                        {
                            SetReg(regs, maskedRegs, keyPtrRegs, dest, baseV);
                        }
                        else if (regs.TryGetValue(indexReg, out uint indexValue) && indexValue < 64)
                        {
                            SetReg(regs, maskedRegs, keyPtrRegs, dest, unchecked((uint) (baseV + (long) indexValue * mem.Scale)));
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
                else if (id == X86InstructionId.X86_INS_LEA && indexReg != X86RegisterId.X86_REG_INVALID &&
                         baseReg == X86RegisterId.X86_REG_INVALID &&
                         regs.TryGetValue(indexReg, out uint leaIndexValue))
                {
                    SetReg(regs, maskedRegs, keyPtrRegs, dest, unchecked((uint) (disp + (long) leaIndexValue * mem.Scale)));
                }
                else
                {
                    SetReg(regs, maskedRegs, keyPtrRegs, dest, null);
                }

                if (newKeyPtr.HasValue && dest != X86RegisterId.X86_REG_INVALID)
                    keyPtrRegs[dest] = newKeyPtr.Value;
            }
            else if (id == X86InstructionId.X86_INS_MOV && ops.Length == 2 && ops[0].Type == X86OperandType.Register)
            {
                X86RegisterId dest = NormalizeRegister(ops[0].Register.Id);
                if (ops[1].Type == X86OperandType.Immediate)
                {
                    uint value = unchecked((uint) ops[1].Immediate);
                    SetReg(regs, maskedRegs, keyPtrRegs, dest, value);
                    candidates.Add(value);
                }
                else if (ops[1].Type == X86OperandType.Register)
                {
                    X86RegisterId src = NormalizeRegister(ops[1].Register.Id);
                    bool srcMasked = src != X86RegisterId.X86_REG_INVALID && maskedRegs.Contains(src);
                    SetReg(regs, maskedRegs, keyPtrRegs, dest, src != X86RegisterId.X86_REG_INVALID &&
                                       regs.TryGetValue(src, out uint value)
                        ? value
                        : (uint?) null);
                    if (srcMasked && dest != X86RegisterId.X86_REG_INVALID)
                        maskedRegs.Add(dest);
                }
                else
                {
                    SetReg(regs, maskedRegs, keyPtrRegs, dest, null);
                }
            }
            else if (id == X86InstructionId.X86_INS_AND && ops.Length == 2 &&
                     ops[0].Type == X86OperandType.Register &&
                     ops[1].Type == X86OperandType.Immediate && ops[1].Immediate == 0x7f)
            {
                X86RegisterId dest = NormalizeRegister(ops[0].Register.Id);
                SetReg(regs, maskedRegs, keyPtrRegs, dest, null);
                if (dest != X86RegisterId.X86_REG_INVALID)
                    maskedRegs.Add(dest);
            }
            else if (id is X86InstructionId.X86_INS_ADD or X86InstructionId.X86_INS_SUB
                && ops.Length == 2 && ops[0].Type == X86OperandType.Register)
            {
                X86RegisterId dest = NormalizeRegister(ops[0].Register.Id);
                if (dest != X86RegisterId.X86_REG_INVALID && dest != X86RegisterId.X86_REG_EBP)
                {
                    uint? newKeyPtr = null;
                    if (id == X86InstructionId.X86_INS_ADD && ops[1].Type == X86OperandType.Register)
                    {
                        X86RegisterId srcReg = NormalizeRegister(ops[1].Register.Id);
                        if (srcReg != X86RegisterId.X86_REG_INVALID && maskedRegs.Contains(srcReg) &&
                            regs.TryGetValue(dest, out uint existingBase))
                        {
                            newKeyPtr = existingBase;
                        }
                    }

                    if (ops[1].Type == X86OperandType.Immediate && regs.TryGetValue(dest, out uint current))
                    {
                        long delta = id == X86InstructionId.X86_INS_ADD ? ops[1].Immediate : -ops[1].Immediate;
                        uint value = unchecked((uint) (current + delta));
                        SetReg(regs, maskedRegs, keyPtrRegs, dest, value);
                        candidates.Add(value);
                    }
                    else if (ops[1].Type == X86OperandType.Register)
                    {
                        X86RegisterId src = NormalizeRegister(ops[1].Register.Id);
                        if (src != X86RegisterId.X86_REG_INVALID && regs.TryGetValue(src, out uint srcValue) &&
                            regs.TryGetValue(dest, out uint destValue))
                        {
                            uint value = id == X86InstructionId.X86_INS_ADD
                                ? unchecked(destValue + srcValue)
                                : unchecked(destValue - srcValue);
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

                    if (newKeyPtr.HasValue)
                        keyPtrRegs[dest] = newKeyPtr.Value;
                }
            }
            else if (id == X86InstructionId.X86_INS_XOR && ops.Length == 2 &&
                     ops[0].Type == X86OperandType.Register && ops[1].Type == X86OperandType.Register &&
                     ops[0].Register.Id == ops[1].Register.Id)
            {
                X86RegisterId dest = NormalizeRegister(ops[0].Register.Id);
                if (dest != X86RegisterId.X86_REG_INVALID)
                    SetReg(regs, maskedRegs, keyPtrRegs, dest, 0);
            }
            else if (id is X86InstructionId.X86_INS_ADD or X86InstructionId.X86_INS_SUB or X86InstructionId.X86_INS_AND
                or X86InstructionId.X86_INS_OR or X86InstructionId.X86_INS_XOR or X86InstructionId.X86_INS_IMUL
                or X86InstructionId.X86_INS_SHL or X86InstructionId.X86_INS_SHR or X86InstructionId.X86_INS_SAR
                or X86InstructionId.X86_INS_INC or X86InstructionId.X86_INS_DEC or X86InstructionId.X86_INS_XCHG
                or X86InstructionId.X86_INS_NEG or X86InstructionId.X86_INS_NOT or X86InstructionId.X86_INS_MOVZX
                or X86InstructionId.X86_INS_MOVSX or X86InstructionId.X86_INS_ADC or X86InstructionId.X86_INS_SBB
                or X86InstructionId.X86_INS_ROR or X86InstructionId.X86_INS_ROL or X86InstructionId.X86_INS_LEA)
            {
                if (ops.Length > 0 && ops[0].Type == X86OperandType.Register)
                {
                    X86RegisterId dest = NormalizeRegister(ops[0].Register.Id);
                    if (dest != X86RegisterId.X86_REG_INVALID && dest != X86RegisterId.X86_REG_EBP)
                        SetReg(regs, maskedRegs, keyPtrRegs, dest, null);
                }
            }
        }

        return (candidates, keyHints);
    }

    private static void SetReg(
        Dictionary<X86RegisterId, uint> regs,
        HashSet<X86RegisterId> maskedRegs,
        Dictionary<X86RegisterId, uint> keyPtrRegs,
        X86RegisterId reg,
        uint? value)
    {
        if (reg != X86RegisterId.X86_REG_INVALID)
        {
            maskedRegs.Remove(reg);
            keyPtrRegs.Remove(reg);
        }
        SetReg(regs, reg, value);
    }

    private static void SetReg(Dictionary<X86RegisterId, uint> regs, X86RegisterId reg, uint? value)
    {
        if (reg == X86RegisterId.X86_REG_INVALID)
            return;

        if (value.HasValue)
            regs[reg] = value.Value;
        else
            regs.Remove(reg);
    }

    private static X86RegisterId NormalizeRegister(X86RegisterId id)
    {
        return id switch
        {
            X86RegisterId.X86_REG_AL or X86RegisterId.X86_REG_AH or X86RegisterId.X86_REG_AX or X86RegisterId.X86_REG_EAX
                => X86RegisterId.X86_REG_EAX,
            X86RegisterId.X86_REG_BL or X86RegisterId.X86_REG_BH or X86RegisterId.X86_REG_BX or X86RegisterId.X86_REG_EBX
                => X86RegisterId.X86_REG_EBX,
            X86RegisterId.X86_REG_CL or X86RegisterId.X86_REG_CH or X86RegisterId.X86_REG_CX or X86RegisterId.X86_REG_ECX
                => X86RegisterId.X86_REG_ECX,
            X86RegisterId.X86_REG_DL or X86RegisterId.X86_REG_DH or X86RegisterId.X86_REG_DX or X86RegisterId.X86_REG_EDX
                => X86RegisterId.X86_REG_EDX,
            X86RegisterId.X86_REG_SIL or X86RegisterId.X86_REG_SI or X86RegisterId.X86_REG_ESI
                => X86RegisterId.X86_REG_ESI,
            X86RegisterId.X86_REG_DIL or X86RegisterId.X86_REG_DI or X86RegisterId.X86_REG_EDI
                => X86RegisterId.X86_REG_EDI,
            X86RegisterId.X86_REG_SPL or X86RegisterId.X86_REG_SP or X86RegisterId.X86_REG_ESP
                => X86RegisterId.X86_REG_ESP,
            X86RegisterId.X86_REG_BPL or X86RegisterId.X86_REG_BP or X86RegisterId.X86_REG_EBP
                => X86RegisterId.X86_REG_EBP,
            _ => X86RegisterId.X86_REG_INVALID
        };
    }
}
