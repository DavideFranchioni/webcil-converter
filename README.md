# webcil-converter

A tiny, dependency-free tool that converts .NET **WebCIL** files (`.webcil` or
`.wasm` wrapping a WebCIL payload) into standard **PE** (`.dll`) files that any
IL decompiler can read — ILSpy, dnSpy, dotPeek, JetBrains Rider, and others.

Single source file, ~200 lines of C#, no NuGet dependencies.

## Why this exists

Starting with **.NET 9 / Blazor 9**, the framework ships browser-side
assemblies in a Microsoft-internal compact container called **WebCIL**.
Decompilers expect a real PE header, so the moment you point them at a
`.webcil` (or a `.wasm` containing a WebCIL payload) they bail out.

The official Microsoft tooling can do the conversion, but it requires pulling
in `Microsoft.NET.WebAssembly.Webcil` and its transitive dependencies — which
is a non-starter in a constrained environment such as a security-audit VM, an
incident-response box, or a CI runner that must stay minimal.

This tool replicates the format logic inline. Drop `Program.cs` into any
directory with the .NET 8+ SDK installed, and you have a working converter.

## Usage

```bash
# Build
dotnet build -c Release

# Run on one or more files
dotnet run --no-build -c Release -- path/to/Assembly.webcil
dotnet run --no-build -c Release -- path/to/Assembly.wasm
dotnet run --no-build -c Release -- *.wasm
```

The output `.dll` is written next to each input file. Exit code is `0` if
every conversion succeeded, `1` otherwise.

```text
$ dotnet run --no-build -c Release -- BlazorMonaco.wasm
  BlazorMonaco.wasm -> BlazorMonaco.dll (262,656 bytes, 3 sections, CLR rva=00002008/sz=00000048)
```

Then open the resulting `.dll` in any IL decompiler.

## How it works

A `.webcil` file (or a `.wasm` carrying one) contains:

1. A 4-byte `WbIL` magic
2. A 24-byte header describing CLR / debug data-directory locations and the
   number of COFF-like sections
3. A section table (16 bytes per entry)
4. The section bodies — including the CLR metadata blob that decompilers
   actually care about

The converter:

1. Scans for the `WbIL` magic (works for raw `.webcil` and `.wasm`-wrapped
   payloads alike).
2. Parses the WebCIL header and section table.
3. Synthesizes a minimal valid PE32 wrapper: DOS stub, COFF file header,
   PE32 optional header, section table.
4. Wires the original CLR and debug data directories into the new optional
   header so decompilers find the metadata at the expected RVAs.
5. Appends the original section bodies, padded to the standard 0x200 file
   alignment.

Section names are set to `.text` for all sections — decompilers locate the
CLR metadata through the data directory RVA, not by section name, so the
choice does not matter.

Format reference: [dotnet/runtime — Microsoft.NET.WebAssembly.Webcil](https://github.com/dotnet/runtime/tree/main/src/mono/wasm/Wasi.Build.Tests/build/Microsoft.NET.WebAssembly.Webcil)

## Tested against

This converter has been validated end-to-end against multiple Blazor 9+
WebAssembly libraries, including the popular open-source ones below. After
conversion, `ilspycmd` decompiles each one back to readable C# without
errors:

- `Blazor.Diagrams.Core`
- `BlazorMonaco`
- `Google.Protobuf`
- `Grpc.Net.Client`
- `HotChocolate.Abstractions`

The `file` utility identifies every output as
`PE32 executable ... Intel i386 Mono/.Net assembly`.

## Requirements

- .NET 8 SDK or later

## License

MIT — see [LICENSE](./LICENSE).
