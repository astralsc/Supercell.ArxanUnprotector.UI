// ---------------------------------------------------------------
// BypassCreateGameMainAction.cs
// ---------------------------------------------------------------
using System;
using Supercell.ArxanUnprotector;

namespace Supercell.ArxanUnprotector.Actions
{
    /// <summary>
    ///   Patches the prologue of Java_com_supercell_titan_GameApp_createGameMain
    //   in a loaded libg.so so the function never crashes.
    //   The code discovers the function's virtual address from the
    //   library's init‑function list (no hard‑coded file offsets) and
    //   NOPs the first 3 bytes at the computed file offset.
    // </summary>
    public class BypassCreateGameMainAction : IAction
    {
        // 3 bytes we will replace with NOP (0x90 0x90 0x90)
        private const int PrologueLength = 3;

        // -----------------------------------------------------------------
        //  Helper: turn a virtual address (as reported by the library) into
        //  a file offset by walking the ELF PT_LOAD segments.
        //  This method reads the library's internal _fileData, which is
        //   protected but accessible in the same assembly.
        // -----------------------------------------------------------------
        private static int VaToFileOffset(Library lib, int virtualAddress)
        {
            byte[] fd = lib._fileData;

            // ELF32 program‑header offset, entry size and count (all at fixed bytes)
            int e_phoff = BitConverter.ToInt32(fd, 28);
            short e_phentsize = BitConverter.ToInt16(fd, 42);
            short e_phnum = BitConverter.ToInt16(fd, 44);

            for (int i = 0; i < e_phnum; i++)
            {
                int segOff = e_phoff + i * e_phentsize;
                // p_type (4) = offset 0, p_flags (4) = offset 8,
                // p_vaddr (4) = offset 16, p_offset (4) = offset 24,
                // p_filesz (4) = offset 32
                uint pType = BitConverter.ToUInt32(fd, segOff);
                if (pType != 1) continue;               // 1 == PT_LOAD

                uint pVaddr = BitConverter.ToUInt32(fd, segOff + 16);
                uint pOffset = BitConverter.ToUInt32(fd, segOff + 24);
                uint pFilesz = BitConverter.ToUInt32(fd, segOff + 32);

                if (virtualAddress >= (int)pVaddr &&
                    virtualAddress < (int)(pVaddr + pFilesz))
                {
                    // file_offset = (virtualAddress - p_vaddr) + p_offset
                    return (int)(virtualAddress - (int)pVaddr + (int)pOffset);
                }
            }
            throw new InvalidOperationException("Virtual address not inside any PT_LOAD segment");
        }

        // -----------------------------------------------------------------
        //  Core: locate the function, map VA→offset, NOP the prologue,
        //  and write the patched .so to the supplied output path.
        // -----------------------------------------------------------------
        public string Execute(Library originalLibrary, Library modifiedLibrary,
                              string outputPath)
        {
            // -----------------------------------------------------------------
            //  1️⃣  Use the library that was passed in (it already contains the
            //      .so data, range‑tables, init‑function list, etc.)
            // -----------------------------------------------------------------
            var lib = modifiedLibrary ?? originalLibrary;
            if (lib == null)
                return "❌ No library loaded";

            // -----------------------------------------------------------------
            //  2️⃣  Find the virtual address of createGameMain.
            //      The Arxan protector always places the JNI native wrapper
            //      as the first function in InitFunctions.
            // -----------------------------------------------------------------
            if (lib.InitFunctions == null || lib.InitFunctions.Count() == 0)
                return "❌ No init functions found in the library";

            int createGameMainVA = lib.InitFunctions.First();
            Console.WriteLine($"✅ Found createGameMain at VA 0x{createGameMainVA:X} (first init function)");

            // -----------------------------------------------------------------
            //  3️⃣  Convert that virtual address to a file offset.
            // -----------------------------------------------------------------
            int fileOffset = VaToFileOffset(lib, createGameMainVA);
            Console.WriteLine($"📍  VA→file‑offset: 0x{fileOffset:X}");

            // -----------------------------------------------------------------
            //  4️⃣  Patch the first PrologueLength bytes with NOP (0x90).
            // -----------------------------------------------------------------
            if (fileOffset + PrologueLength > lib._fileData.Length)
                return $"❌ File offset 0x{fileOffset:X} out of range";

            for (int i = 0; i < PrologueLength; i++)
                lib._fileData[fileOffset + i] = 0x90;
            Console.WriteLine($"🛠️  Patched first {PrologueLength} bytes at 0x{fileOffset:X} with NOPs");

            // -----------------------------------------------------------------
            //  5️⃣  Write the patched .so to the caller‑supplied output path.
            //      Library has a concrete Save method (e.g. DecryptStringsAction
            //      calls it) which writes the current _fileData to disk.
            // -----------------------------------------------------------------
            try
            {
                lib.Save(outputPath);
                Console.WriteLine($"💾  Patched .so written to {outputPath}");
            }
            catch (Exception ex)
            {
                return $"❌ Failed to write patched .so: {ex.Message}";
            }

            return "Success!";
        }
    }
}
