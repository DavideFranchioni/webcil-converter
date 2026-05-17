using System;
using System.IO;

namespace WebcilConverter;

/// <summary>
/// Converts .NET WebAssembly WebCIL files (.webcil or .wasm wrapping a WebCIL
/// payload) into standard PE (.dll) files that any IL decompiler can read
/// (ILSpy, dnSpy, dotPeek).
///
/// WebCIL is the compact Microsoft container format used by Blazor 9+ to ship
/// assemblies to the browser. Standard decompilers expect a PE header; this
/// tool rebuilds a minimal valid PE32 wrapper around the WebCIL payload's CLR
/// metadata section, restoring full IL-level readability without requiring the
/// Microsoft.NET.WebAssembly.Webcil NuGet package.
///
/// Format reference:
///   https://github.com/dotnet/runtime/blob/main/src/mono/wasm/Wasi.Build.Tests/build/Microsoft.NET.WebAssembly.Webcil
/// </summary>
class Program
{
    // WebCIL header layout (little-endian, after the 4-byte 'WbIL' magic):
    //   uint16  version_major
    //   uint16  version_minor
    //   ushort  coff_sections     number of section table entries
    //   ushort  reserved
    //   uint32  pe_cli_header_rva RVA of the CLR (Cor20) header
    //   uint32  pe_cli_header_size
    //   uint32  pe_debug_rva
    //   uint32  pe_debug_size
    // Total header size: 24 bytes (excluding the magic).
    //
    // Section table entry layout (16 bytes each, repeated coff_sections times):
    //   uint32  virtual_size
    //   uint32  virtual_address
    //   uint32  size_of_raw_data
    //   uint32  pointer_to_raw_data   offset from the start of the WebCIL payload

    static int Main(string[] args)
    {
        if (args.Length == 0 || args[0] == "--help" || args[0] == "-h")
        {
            Console.WriteLine("webcil-converter — converts .webcil / .wasm WebCIL payloads to .dll");
            Console.WriteLine();
            Console.WriteLine("usage:");
            Console.WriteLine("  webcil-converter <file.webcil|file.wasm> [more files ...]");
            Console.WriteLine();
            Console.WriteLine("output: a .dll file is written next to each input file.");
            return args.Length == 0 ? 1 : 0;
        }

        int failures = 0;
        foreach (var inpath in args)
        {
            try
            {
                Convert(inpath);
            }
            catch (Exception e)
            {
                Console.WriteLine($"  {inpath} FAILED: {e.Message}");
                failures++;
            }
        }
        return failures == 0 ? 0 : 1;
    }

    static void Convert(string inpath)
    {
        if (!File.Exists(inpath))
            throw new FileNotFoundException($"input file not found: {inpath}");

        var raw = File.ReadAllBytes(inpath);

        // Locate the 'WbIL' magic. In a .webcil file it is at offset 0; in a
        // .wasm wrapper it sits after the WASM preamble. A linear scan is both
        // correct and cheap (these files are typically under 10 MB).
        int payloadStart = IndexOf(raw, new byte[] { (byte)'W', (byte)'b', (byte)'I', (byte)'L' });
        if (payloadStart < 0)
            throw new Exception("WbIL magic not found — this is not a WebCIL file");

        using var br = new BinaryReader(new MemoryStream(raw, payloadStart, raw.Length - payloadStart));
        br.ReadBytes(4);                          // magic
        ushort vMajor = br.ReadUInt16();
        ushort vMinor = br.ReadUInt16();
        ushort coffSections = br.ReadUInt16();
        ushort _reserved = br.ReadUInt16();
        uint peCliRva = br.ReadUInt32();
        uint peCliSize = br.ReadUInt32();
        uint peDebugRva = br.ReadUInt32();
        uint peDebugSize = br.ReadUInt32();

        // Read section table.
        var secs = new (uint VirtSize, uint VirtAddr, uint RawSize, uint RawPtr)[coffSections];
        for (int i = 0; i < coffSections; i++)
        {
            secs[i] = (br.ReadUInt32(), br.ReadUInt32(), br.ReadUInt32(), br.ReadUInt32());
        }

        // ---- Build the output PE ----

        // DOS stub: 'MZ' + e_lfanew pointing to the PE signature at 0x80.
        const int peHeaderOff = 0x80;
        var dos = new byte[0x80];
        dos[0] = (byte)'M';
        dos[1] = (byte)'Z';
        BitConverter.GetBytes(peHeaderOff).CopyTo(dos.AsSpan(0x3c));

        // COFF file header: 4-byte signature + 20-byte header = 24 bytes.
        var coff = new MemoryStream();
        coff.Write(new byte[] { (byte)'P', (byte)'E', 0, 0 });
        coff.Write(BitConverter.GetBytes((ushort)0x14c));   // Machine = i386
        coff.Write(BitConverter.GetBytes(coffSections));
        coff.Write(BitConverter.GetBytes((uint)0));         // TimeDateStamp
        coff.Write(BitConverter.GetBytes((uint)0));         // PointerToSymbolTable
        coff.Write(BitConverter.GetBytes((uint)0));         // NumberOfSymbols
        coff.Write(BitConverter.GetBytes((ushort)0xE0));    // SizeOfOptionalHeader
        coff.Write(BitConverter.GetBytes((ushort)0x2102));  // Characteristics: EXECUTABLE_IMAGE | 32BIT_MACHINE | DLL

        // PE32 optional header (0xE0 bytes).
        var opt = new byte[0xE0];
        BitConverter.GetBytes((ushort)0x10b).CopyTo(opt.AsSpan(0));    // PE32 magic
        opt[2] = 8;                                                    // MajorLinkerVersion
        opt[3] = 0;                                                    // MinorLinkerVersion
        BitConverter.GetBytes((uint)0x2000).CopyTo(opt.AsSpan(0x20));  // SectionAlignment
        BitConverter.GetBytes((uint)0x200).CopyTo(opt.AsSpan(0x24));   // FileAlignment

        uint maxVaEnd = 0;
        foreach (var s in secs) maxVaEnd = Math.Max(maxVaEnd, s.VirtAddr + s.VirtSize);
        uint sizeOfImage = (maxVaEnd + 0x1FFFu) & ~0x1FFFu;
        if (sizeOfImage < 0x2000) sizeOfImage = 0x2000;
        BitConverter.GetBytes(sizeOfImage).CopyTo(opt.AsSpan(0x38));   // SizeOfImage
        BitConverter.GetBytes((uint)0x200).CopyTo(opt.AsSpan(0x3C));   // SizeOfHeaders
        BitConverter.GetBytes((uint)16).CopyTo(opt.AsSpan(0x5C));      // NumberOfRvaAndSizes

        // Data directories: Debug (index 6) and CLR runtime header (index 14)
        // are the two that matter for IL-level decompilation.
        BitConverter.GetBytes(peDebugRva).CopyTo(opt.AsSpan(0x60 + 6 * 8));
        BitConverter.GetBytes(peDebugSize).CopyTo(opt.AsSpan(0x60 + 6 * 8 + 4));
        BitConverter.GetBytes(peCliRva).CopyTo(opt.AsSpan(0x60 + 14 * 8));
        BitConverter.GetBytes(peCliSize).CopyTo(opt.AsSpan(0x60 + 14 * 8 + 4));

        // Section table (40 bytes per entry).
        var secTable = new MemoryStream();
        uint headersSize = (uint)(0x80 + 24 + 0xE0 + coffSections * 40);
        uint headersAligned = (headersSize + 0x1FFu) & ~0x1FFu;
        uint fileOff = headersAligned;
        foreach (var s in secs)
        {
            // Section name (8 bytes, null-padded). '.text' is fine here:
            // IL decompilers locate sections via the CLR data directory RVA,
            // not by section name.
            secTable.Write(new byte[] { (byte)'.', (byte)'t', (byte)'e', (byte)'x', (byte)'t', 0, 0, 0 });
            secTable.Write(BitConverter.GetBytes(s.VirtSize));
            secTable.Write(BitConverter.GetBytes(s.VirtAddr));
            secTable.Write(BitConverter.GetBytes(s.RawSize));
            secTable.Write(BitConverter.GetBytes(fileOff));
            secTable.Write(BitConverter.GetBytes((uint)0));            // PointerToRelocations
            secTable.Write(BitConverter.GetBytes((uint)0));            // PointerToLinenumbers
            secTable.Write(BitConverter.GetBytes((uint)0));            // NumberOfRelocations
            secTable.Write(BitConverter.GetBytes((uint)0));            // NumberOfLinenumbers
            secTable.Write(BitConverter.GetBytes((uint)0x60000020));   // Characteristics: CODE | EXECUTE | READ
            fileOff += (s.RawSize + 0x1FFu) & ~0x1FFu;
        }

        using var outMs = new MemoryStream();
        outMs.Write(dos);
        outMs.Write(coff.ToArray());
        outMs.Write(opt);
        outMs.Write(secTable.ToArray());
        while (outMs.Length < headersAligned) outMs.WriteByte(0);

        // Append each section's raw bytes from the original WebCIL payload,
        // padded up to FileAlignment.
        foreach (var s in secs)
        {
            var bodyStart = payloadStart + (int)s.RawPtr;
            var body = new byte[(s.RawSize + 0x1FFu) & ~0x1FFu];
            int actual = (int)Math.Min(s.RawSize, raw.Length - bodyStart);
            if (actual > 0) Array.Copy(raw, bodyStart, body, 0, actual);
            outMs.Write(body);
        }

        var outpath = Path.ChangeExtension(inpath, ".dll");
        File.WriteAllBytes(outpath, outMs.ToArray());
        Console.WriteLine($"  {Path.GetFileName(inpath)} -> {Path.GetFileName(outpath)} ({outMs.Length:N0} bytes, {secs.Length} sections, CLR rva={peCliRva:X8}/sz={peCliSize:X8})");
    }

    static int IndexOf(byte[] hay, byte[] needle)
    {
        for (int i = 0; i + needle.Length <= hay.Length; i++)
        {
            bool ok = true;
            for (int j = 0; j < needle.Length; j++)
                if (hay[i + j] != needle[j]) { ok = false; break; }
            if (ok) return i;
        }
        return -1;
    }
}
