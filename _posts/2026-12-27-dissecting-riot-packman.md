---
title: "Dissecting Riot Packman: Autonomous x64 Unpacking with Triton & Unicorn"
date: 2026-12-27 18:00:00 +0300
categories: [Reverse Engineering, Unpacking]
tags: [windows-internals, pe64, unicorn, triton, packman, iat-reconstruction, anti-debug]
---

Riot's **Packman** protector (shipped on `League of Legends.exe`) is not a traditional compressor like UPX or a full-function bytecode VM like VMProtect. Instead, it is a custom x64 PE32+ crypter and runtime loader that layers **in-place section encryption**, flattened spaghetti control flow with opaque predicates, direct `ntdll` anti-debug syscalls, `PEB->ApiSetMap`-backed dynamic import resolution, trampoline-based IAT indirection, and redirected PE data directories (`IMPORT`, `EXPORT`, `EXCEPTION`, `TLS`, and `LOAD_CONFIG`).

In this deep-dive, we reverse-engineer Packman's full initialization and protection pipeline **without ever executing the binary natively**. Combining **Triton** (symbolic execution + Z3/SMT) with **Unicorn** (concrete x86-64 emulation), we:

1. Symbolically recover the Original Entry Point (OEP), abort guard conditions, and original TLS callbacks.
2. Emulate Packman's full anti-debug syscall chain, `PEB->Ldr`, and real Windows `PEB->ApiSetMap` to decrypt `.text`, `.rdata`, `.data`, and `.pdata` all the way to OEP.
3. Combine Triton + Unicorn to de-trampoline all **442 IAT slots** and reverse-map **23 forwarded `ntdll` exports** back to their canonical `KERNEL32`/`USER32` names.
4. Unwrap **423 Wwise (`AK::SoundEngine`) export stubs**, recover the real `.data` `_tls_index`, strip **~12.34 MB** of Packman sections, and resolve the Windows 11 `MiParseImageLoadConfig` (`LOAD_CONFIG + 0x100`) rejection pitfall so the rebuilt PE64 passes kernel `SEC_IMAGE` validation (`last_error = 0`).

```text
                        [ Packed PE64 (44.09 MB) ]
                                    |
        +---------------------------+---------------------------+
        |                                                       |
[ Stage 1: Triton Symbolic ]                         [ Stage 2: Unicorn Concrete ]
  - Entry stub @ 0x1421e1a0c                           - Map PE + ntdll/kernel32/kernelbase
  - Solve abort EAX (0, 0xd4494e49)                    - Map real ApiSetMap (.apiset -> PEB+0x68)
  - Recover OEP (0x1417bf6e4)                          - Emulate anti-debug syscalls + LdrLoadDll
  - Unwrap TLS CBs (0x1417c00d8, 0x1417c0150)          - Decrypt .text/.rdata/.data/.pdata -> OEP
        |                                                       |
        +---------------------------+---------------------------+
                                    v
             [ Stage 3: Triton + Unicorn IAT De-Trampolining ]
               - Triton extracts (magic, imm0, imm1) from 441 .riot1 stubs
               - Unicorn invokes 0x1421e1a90 -> real API VA (442/442)
               - Reverse-map 23 forwarded exports (KERNEL32/USER32 -> NTDLL)
                                    |
                                    v
             [ Stage 4: Clean PE64 Rebuild & Strip (31.76 MB) ]
               - Strip .riot2, .toir, .riot0, .riot1, .reloc (-12.34 MB)
               - Unwrap 423 Wwise E9 export stubs -> .text
               - Restore real _tls_index (0x141d941d8), .pdata, .idata
               - Clear ASLR/BASERELOC & sanitize LOAD_CONFIG + 0x100
```

---

## 1. Static Reconnaissance: PE64 Layout & Section Anatomy

The target sample is an x64 PE32+ GUI executable (`ImageBase = 0x140000000`, `SizeOfImage = 0x2afd000`, `44,095,936` bytes, `DllCharacteristics = 0x8060`). Inspecting its 13 sections reveals the core Packman footprint immediately:

| Section | VirtualAddress | VirtualSize | RawSize | Packed Entropy | Characteristics | Role |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `.text` | `0x00001000` | `0x01858268` | `0x01859000` | `8.000` | `0x60000020` (RX) | Encrypted game code |
| `.rdata` | `0x0185a000` | `0x0041836a` | `0x00419000` | `8.000` | `0x40000040` (R) | Encrypted rodata + original IAT |
| `.data` | `0x01c73000` | `0x00122fa4` | `0x00031000` | `7.999` | `0xc0000040` (RW) | Encrypted initialized data + `.bss` |
| `.pdata` | `0x01d96000` | `0x0016872c` | `0x00169000` | `8.000` | `0x40000040` (R) | Encrypted `RUNTIME_FUNCTION` table |
| `CPADinfo` | `0x01eff000` | `0x00000038` | `0x00001000` | `0.020` | `0xc0000040` (RW) | MSVC linker metadata |
| `.rodata` | `0x01f00000` | `0x00000b70` | `0x00001000` | `3.577` | `0x40000040` (R) | Unencrypted rodata |
| `_RDATA` | `0x01f01000` | `0x00002408` | `0x00003000` | `4.889` | `0x40000040` (R) | MSVC CRT read-only data |
| `.rsrc` | `0x01f04000` | `0x0002dc98` | `0x0002e000` | `7.134` | `0x40000040` (R) | Standard PE resources |
| `.riot2` | `0x01f32000` | `0x000401ac` | `0x00041000` | `0.000` | `0x42000040` (R, Disc) | Zeroed reserved region (~266 KB) |
| `.toir` | `0x01f73000` | `0x00001000` | `0x00001000` | `0.013` | `0x40000000` (R) | Packman config (`01 00 08 00 d8 03 00 00`) |
| `.riot0` | `0x01f74000` | `0x0022f000` | `0x0022f000` | `6.858` | `0xc0000040` (RW) | `VG` header (`0b 02 47 56`), IAT table, redirected dirs |
| `.riot1` | `0x021a3000` | `0x00919000` | `0x00919000` | `6.621` | `0x60000060` (RX) | Obfuscated unpacker, TLS/Export stubs, IAT trampolines |
| `.reloc` | `0x02abc000` | `0x00041000` | `0x00041000` | `0.004` | `0x42000040` (R, Disc) | Only `0x50` bytes active (`.riot1` relocs) |

### Redirected Data Directories

Packman leaves `DEBUG` (`0x01b17750`) and `LOAD_CONFIG` (`0x01b17610`) pointing into `.rdata` (decrypted at runtime), but redirects four critical directories into `.riot0`:

- `IMAGE_DIRECTORY_ENTRY_EXPORT` -> `0x021360b8` (`Size = 0x72fb`)
- `IMAGE_DIRECTORY_ENTRY_IMPORT` -> `0x02147a7e` (`Size = 0x208`, 25 DLLs, `FirstThunk` slots inside `.riot0` at `0x02147c88..0x02148b18` initialized to `1`)
- `IMAGE_DIRECTORY_ENTRY_EXCEPTION` -> `0x01f74138` (`Size = 0x1c1f34`)
- `IMAGE_DIRECTORY_ENTRY_TLS` -> `0x02136070` (`Size = 0x28`, callbacks at `0x1421360a0` pointing into `.riot1`)

Notice also that `.text`, `.rdata`, `.data`, and `.pdata` are **not compressed**—Packman encrypts them in-place with identical raw sizes. That is why an unstripped unpacked dump has virtually the same file size as the packed binary until `.riot2`/`.toir`/`.riot0`/`.riot1`/`.reloc` (~12.34 MB) are stripped.

---

## 2. Bootstrap Stub, Packman Header & Triton Symbolic Recovery

### The Entry Point (`0x1421e1a0c`)

Execution begins in `.riot1` at `0x1421e1a0c`:

```asm
0x1421e1a0c: push     rbx
0x1421e1a0d: push     rcx
0x1421e1a0e: push     rdx
0x1421e1a0f: push     r8
0x1421e1a11: push     r9
0x1421e1a13: sub      rsp, 0x20
0x1421e1a17: lea      rbx, [rip - 0x8e]        ; rbx = 0x1421e1990 (PackmanHeader)
0x1421e1a1e: mov      r8, rbx
0x1421e1a21: call     0x1421c83eb              ; PackmanInit(rcx, rdx, &PackmanHeader)
0x1421e1a26: add      rsp, 0x20
0x1421e1a2a: pop      r9
0x1421e1a2c: pop      r8
0x1421e1a2e: pop      rdx
0x1421e1a2f: pop      rcx
0x1421e1a30: test     eax, eax
0x1421e1a32: je       0x1421e1a50              ; abort if eax == 0
0x1421e1a34: cmp      eax, 0xd4494e49          ; 'INI' (0x494e49) status sentinel
0x1421e1a39: je       0x1421e1a50              ; abort if eax == 0xd4494e49
0x1421e1a3b: movsxd   rax, dword ptr [rbx + 0x28]
0x1421e1a3f: lea      rax, [rax + rbx]         ; 0x1421e1990 - 0x26d990 = 0x141f74000 (.riot0)
0x1421e1a43: mov      rax, qword ptr [rax + 0x10] ; runtime ImageBase written by PackmanInit
0x1421e1a47: mov      ebx, dword ptr [rbx + 0x5c] ; OEP RVA = 0x017bf6e4
0x1421e1a4a: add      rax, rbx
0x1421e1a4d: pop      rbx
0x1421e1a4e: jmp      rax                      ; -> 0x1417bf6e4 (OEP)
0x1421e1a50: pop      rbx
0x1421e1a51: ret
```

### Reconstructed Packman Header (`0x1421e1990`)

Dumping `0x1421e1990..0x1421e1a0f` directly from `.riot1` gives the bootstrap descriptor layout:

```c
struct PackmanHeader {
    uint64_t magic;            // +0x00: 0xb007b007b0077aeb
    uint32_t timestamp;        // +0x08: 0x6b1a6c5f (matches .riot0 + 0x20)
    uint32_t pad_0c;           // +0x0c: 0x00000000
    uint32_t field_10;         // +0x10: 0x00000014
    uint32_t field_14;         // +0x14: 0x00000100
    uint32_t field_18;         // +0x18: 0x00000000
    uint32_t version_flags;    // +0x1c: 0x0101002f
    uint32_t field_20;         // +0x20: 0x008bcb70
    int32_t  field_24;         // +0x24: -0x0003e990
    int32_t  riot0_rel_delta;  // +0x28: -0x0026d990 -> 0x1421e1990 - 0x26d990 = 0x141f74000 (.riot0)
    uint32_t field_2c;         // +0x2c: 0x001c93b8
    uint32_t field_30;         // +0x30: 0x00006780
    uint32_t field_34;         // +0x34: 0x00000138 (.riot0 exception dir offset)
    uint32_t exc_dir_size;     // +0x38: 0x001c1f34 (matches IMAGE_DIRECTORY_ENTRY_EXCEPTION size)
    uint32_t field_3c;         // +0x3c: 0x00000004
    uint8_t  reserved_40[28];  // +0x40..0x5b
    uint32_t oep_rva;          // +0x5c: 0x017bf6e4 -> VA 0x1417bf6e4
    uint64_t image_base;       // +0x60: 0x0000000140000000
    uint32_t riot1_size;       // +0x68: 0x00919000
    uint32_t reloc_rva;        // +0x6c: 0x02abc000
};
```

And the `.riot0` header at `0x141f74000` starts with:

```text
0x141f74000: 0b 02 47 56 38 01 00 00  00 00 00 00 f8 e0 fa ff  |..GV8...........|
0x141f74010: 00 00 00 00 00 00 00 00  00 a0 71 00 90 0e 00 00  |..........q.....|
0x141f74020: 5f 6c 1a 6b 00 00 00 00  00 00 00 00 00 00 00 00  |_l.k............|
```

Notice `47 56` (`'VG'` — Vanguard/Packman) at `+0x02`, `0x00000138` (`EXCEPTION` offset) at `+0x04`, the runtime `ImageBase` slot at `+0x10` (zero on disk, populated during `PackmanInit`), and the matching `0x6b1a6c5f` timestamp at `+0x20`.

### Symbolic Recovery with Triton

Instead of hardcoding offsets from `PackmanHeader`, we load `.riot0` and `.riot1` into a `TritonContext(ARCH.X86_64)`, step from `AddressOfEntryPoint`, and when we hit `call 0x1421c83eb` we step over it, populate the runtime `ImageBase` slot at `rbx + *(int32*)(rbx+0x28) + 0x10`, and **symbolize `eax`**:

```python
if mnem == "call" and init_call_va is None:
    packman_hdr_va = ctx.getConcreteRegisterValue(ctx.registers.rbx)
    rel_off = struct.unpack("<i", bytes(ctx.getConcreteMemoryAreaValue(packman_hdr_va + 0x28, 4)))[0]
    ctx.setConcreteMemoryAreaValue(packman_hdr_va + rel_off + 0x10, struct.pack("<Q", base))

    next_pc = pc + ins.getSize()
    ctx.setConcreteRegisterValue(ctx.registers.rsp, ctx.getConcreteRegisterValue(ctx.registers.rsp) + 8)
    ctx.setConcreteRegisterValue(ctx.registers.rax, 1)
    ctx.symbolizeRegister(ctx.registers.eax, "init_ret_eax")
    ctx.setConcreteRegisterValue(ctx.registers.rip, next_pc)
```

As Triton continues through `test eax, eax; je ...` and `cmp eax, 0xd4494e49; je ...`, querying `ctx.getModel(ctx.getRegisterAst(ctx.registers.zf) == 1)` automatically yields both abort values (`0x0` and `0xd4494e49`), and stopping at `jmp rax` recovers `oep_va = 0x1417bf6e4`.

The exact same Triton loop steps through both packed TLS callbacks (`0x142a9e510` and `0x142a9e550`), stepping over `call 0x1421e1a60` with `rax = 0` and following the tail `jmp` directly to the original TLS callbacks:
- `0x142a9e510` -> **`0x1417c00d8`** (`RVA 0x017c00d8`)
- `0x142a9e550` -> **`0x1417c0150`** (`RVA 0x017c0150`)

---

## 3. Control-Flow Obfuscation, Anti-Debug Syscalls & Emulation

### Spaghetti CFG in `.riot1`

`call 0x1421c83eb` immediately jumps to `0x142266b32`:

```asm
0x142266b32: push     r15 / r14 / r13 / r12 / rsi / rdi / rbp / rbx
0x142266b3e: sub      rsp, 0x28
0x142266b42: mov      rsi, r8
0x142266b45: mov      rbx, rdx
0x142266b48: mov      rdi, rcx
0x142266b4b: movabs   r14, 0xfffff78000000004  ; kernel KUSER_SHARED_DATA+4 constant
0x142266b55: nop
0x142266b56: jmp      0x142266bb3              ; entry into flattened CFG
0x142266b58: call     0x1421e50e0              ; unreachable junk between blocks
0x142266b5d: jge      0x142266ed0
...
```

The entire unpacker is flattened with dead code interleaved between basic blocks. Rather than statically deobfuscating millions of instructions, concrete emulation in Unicorn executes the first 333,000 instructions in milliseconds until Packman walks `gs:[0x60]` -> `PEB->Ldr->InLoadOrderModuleList`, locates `ntdll.dll`, parses its export table, and begins invoking system routines and raw syscalls.

### Complete Anti-Debug & Environment Check Sequence

By mapping real `ntdll.dll`, `kernel32.dll`, and `kernelbase.dll` images into Unicorn and hooking `UC_X86_INS_SYSCALL` (with SSNs extracted dynamically from `ntdll.dll`'s `4c 8b d1 b8 <ssn>` stubs), we observed the exact protection sequence Packman executes:

| # | API / Syscall | Parameters | Expected / Bypassed Behavior | Failure Consequence |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `RtlAddVectoredExceptionHandler` | `First=1, Handler=0x1421d1290` | Return non-null VEH handle | Aborts init |
| 2 | `ZwAllocateVirtualMemory` | `0x7000`, `0x1000`, `0x322000` bytes | Map RW working buffers | Crash |
| 3 | `NtSetInformationProcess` | `Class=0x28` (`ProcessInstrumentationCallback`) | Return `STATUS_SUCCESS` (`0`) | — |
| 4 | `NtCreateThreadEx` | Watchdog thread | Return `STATUS_SUCCESS` (`0`) | — |
| 5 | `NtQuerySystemInformation` | `Class=0x23` (`SystemKernelDebuggerInformation`, len 2) | Write `{0x00, 0x01}` (`NotPresent=1`) | `int 0x29` (`__fastfail(0x41444229)`) @ `0x1424a4d06` |
| 6 | `NtQuerySystemInformation` | `Class=0x95` (`SystemKernelDebuggerInformationEx`, len 3) | Zero 3 bytes (`Allowed/Enabled/Present=0`) | `int 0x29` @ `0x14234989e` |
| 7 | `NtQuerySystemInformation` | `Class=0xa3` (`SystemKernelDebuggerFlags`, len 1) | Write `{0x00}` | `int 0x29` @ `0x1425bb73d` |
| 8 | `NtQueryInformationProcess` | `Class=0x7` (`ProcessDebugPort`) | Zero 8 bytes, return `0` | Anti-debug abort |
| 9 | `NtQueryInformationProcess` | `Class=0x1e` (`ProcessDebugObjectHandle`) | Return `STATUS_PORT_NOT_SET` (`0xC0000353`) | Anti-debug abort |
| 10 | `NtCreateFile` + `NtQueryDirectoryFile` | `\SystemRoot\System32`, `FileDirectoryInformation` (`cls=1`) | Enumerate System32 + Game DLLs (`rpatch.dll`) | `RaiseException(0xe056474e /*'VGN'*/)` |
| 11 | `kernel32!SetTimerQueueTimer` | Callback `0x1421d29d4`, period `0x7530` (30s) | Return `TRUE` (`1`) | — |

Notice how aggressively Packman fails on kernel-debugger checks:

```asm
; Failure path after NtQuerySystemInformation(0x23) when KernelDebuggerNotPresent == 0
0x1424a4cfa: mov      dword ptr [rax + rcx], 0xfffffff9
0x1424a4d01: mov      ecx, 0x41444229
0x1424a4d06: int      0x29                     ; __fastfail(0x41444229)
```

And if `NtQueryDirectoryFile` fails to locate a required module (such as `rpatch.dll` from the game directory), Packman raises a structured Vanguard exception:

```text
RaiseException(
    dwExceptionCode = 0xe056474e,              // 'VGN'
    dwExceptionFlags = 0xc0000025,             // EXCEPTION_NONCONTINUABLE
    nNumberOfArguments = 4,
    lpArguments = [0xd4494e49, 0xfffffff8, 0xffffffffe0000135, 0x56470107]
)
```

---

## 4. In-Place Decryption & The 37 High-Entropy `.text` Pages

Once the anti-debug checks pass, Packman issues **1,172 calls to `NtProtectVirtualMemory`** (`PAGE_READWRITE` -> decrypt -> `PAGE_EXECUTE_READ`), decrypting:
- `.text` (`0x140001000`, size `0x1859000`) — entropy drops `8.000 -> 6.565`
- `.rdata` in split chunks (`0x14185aec8`, size `0x2bc748`; `0x141b177a4`, size `0x9a64`; etc.) — explicitly skipping the IAT (`0x14185a000..0x14185aec8`) and `LOAD_CONFIG`/`DEBUG` headers — entropy drops `8.000 -> 5.805`
- `.data` page by page (`0x141c73000..0x141ca3000`) — entropy drops `7.999 -> 4.380`
- `.pdata` (`0x141d96000`, size `0x16872c`) — entropy drops `8.000 -> 6.776`

### Verifying the 37 High-Entropy Pages in `.text`

A per-page entropy scan of decrypted `.text` (6,233 pages) flags **37 contiguous pages** (`0x46000..0x6a000`, 148 KB) still above `7.92` entropy. At first glance, this looks like on-demand VEH-encrypted pages. Checking `.pdata` and page boundaries proves otherwise:

- `.pdata` contains **123,033 / 123,033** valid `RUNTIME_FUNCTION` records (`BeginAddress < EndAddress` inside `.text`), and **0 of them** overlap `[0x46000, 0x6b000)`.
- `0x45fe0..0x45fff` is `0xCC` (`int3`) function padding immediately before `0x46000`, and `0x6b000` begins a constant table (`ff ff ... 00 00 ... 01 00 00 00 ff ff ff ff`).

Those 37 pages are an embedded high-entropy data/blob region inside `.text`, not missed encrypted code.

---

## 5. Dynamic DLL Loading & `PEB->ApiSetMap` Emulation

After section decryption, Packman calls `ntdll!LdrLoadDll` for each of the game's imported DLLs (`dinput8.dll`, `xinput1_4.dll`, `d3d11.dll`, `dxgi.dll`, `rpatch.dll`, `advapi32.dll`, `crypt32.dll`, `dbghelp.dll`, `dnsapi.dll`, `gdi32.dll`, `iphlpapi.dll`, `ole32.dll`, `oleaut32.dll`, `rpcrt4.dll`, `shell32.dll`, `shlwapi.dll`, `user32.dll`, `version.dll`, `winmm.dll`, `ws2_32.dll`, `imagehlp.dll`, `imm32.dll`, `wintrust.dll`).

Two subtle Windows internals requirements surface here:

1. **Live `PEB->Ldr` Insertion:** Packman does not merely trust the `ModuleHandle` returned by `LdrLoadDll`; it subsequently walks `PEB->Ldr` (`InLoadOrderModuleList`, `InMemoryOrderModuleList`, `InInitializationOrderModuleList`) to validate each loaded module. Our `LdrLoadDll` stub therefore allocates a `0x140`-byte `LDR_DATA_TABLE_ENTRY` and links it into all three circular lists on the fly.
2. **Real Windows `ApiSetMap` at `PEB + 0x68`:** As soon as Packman reaches `advapi32.dll` (and later `ole32.dll` / `dbghelp.dll`), it encounters API-Set forwarders like `api-ms-win-core-registry-l1-1-0.RegOpenKeyExW` and attempts to resolve them via `PEB->ApiSetMap` (`PEB + 0x68`). If `PEB + 0x68` is null, emulation crashes immediately at `0x1427a752b`.

The cleanest solution is to map the real `.apiset` section (`172,032` bytes) straight out of `C:\Windows\System32\apisetschema.dll` into Unicorn and write its base address to `PEB + 0x68`:

```python
apiset_pe = pefile.PE(os.path.join(SYS32_DIR, "apisetschema.dll"), fast_load=True)
for s in apiset_pe.sections:
    if s.Name.rstrip(b"\x00") == b".apiset":
        apiset_data = s.get_data()
        apiset_base = 0x7FD00000
        mu.mem_map(apiset_base, align_up(len(apiset_data), 0x1000), UC_PROT_ALL)
        mu.mem_write(apiset_base, apiset_data)
        mu.mem_write(peb + 0x68, struct.pack("<Q", apiset_base))
        break
```

With `ApiSetMap` mapped, Packman automatically resolves secondary host DLLs (`cryptbase.dll`, `dbgcore.dll`, `combase.dll`), fills all 442 IAT slots, and jumps straight to OEP `0x1417bf6e4`:

```asm
0x1417bf6e4: sub      rsp, 0x28
0x1417bf6e8: call     0x1417c0510    ; __security_init_cookie
0x1417bf6ed: add      rsp, 0x28
0x1417bf6f1: jmp      0x1417bf568    ; __scrt_common_main_seh
```

---

## 6. IAT Trampoline Internals & Hybrid De-Trampolining

At OEP, `.rdata` (`0x0185a000 .. 0x0185ae88`) contains 24 contiguous non-zero blocks (442 slots total, matching MSVC's ASCII-sorted DLL IAT layout; `ntdll.dll!RtlPcToFileHeader` is only used by the packer stub). Every protected slot points to a `0x40`-byte trampoline in `.riot1`.

### The `.riot0` IAT Record Table (`0x0213d3b8 + imm0`)

Each IAT slot has a `0x18`-byte descriptor in `.riot0`:

```c
struct PackmanIatRecord {
    uint32_t iat_rva;        // +0x00 (overwritten at runtime with resolved 64-bit API VA!)
    uint32_t flags;          // +0x04 (7 = trampoline-protected)
    uint32_t hash1;          // +0x08
    uint32_t hash2;          // +0x0c
    uint32_t trampoline_rva; // +0x10 (in .riot1, 0x40-byte stride)
    uint32_t delta;          // +0x14
};
```

For example, the four `KERNEL32.dll` imports called by `__security_init_cookie` (`0x1417c0510`):

| API | IAT RVA | `.riot0` Record | `imm0` | `imm1` | Trampoline VA |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `GetCurrentProcessId` | `0x185a560` | `0x213e818` | `0x1460` | `0x22a0` | `0x142aa2ec0` |
| `GetCurrentThreadId` | `0x185a578` | `0x213e860` | `0x14a8` | `0x2240` | `0x142aa2f80` |
| `QueryPerformanceCounter` | `0x185a6d0` | `0x213ec68` | `0x18b0` | `0x1ce0` | `0x142aa3a40` |
| `GetSystemTimeAsFileTime` | `0x185a820` | `0x213f058` | `0x1ca0` | `0x17a0` | `0x142aa44c0` |

### Trampoline & Resolver Wrapper Disassembly

Each trampoline passes `(ecx = 0x56470004, rdx = &{imm0, imm1})` to `0x1421e1a90` and tail-jumps to `rax`:

```asm
0x142aa2ec0: push     rcx
0x142aa2ec1: push     rdx
0x142aa2ec2: sub      rsp, 0x38
0x142aa2ec6: xor      ecx, ecx
0x142aa2ec8: lea      rdx, [rsp + 0x28]
0x142aa2ecd: mov      dword ptr [rdx], 0x1460
0x142aa2ed3: mov      dword ptr [rdx + 4], 0x22a0
0x142aa2eda: mov      ecx, 0x56470004
0x142aa2edf: call     0x1421e1a90
0x142aa2ee4: add      rsp, 0x38
0x142aa2ee8: pop      rdx
0x142aa2ee9: pop      rcx
0x142aa2eea: jmp      rax
```

The resolver wrapper `0x1421e1a90` preserves `xmm0..xmm3`, validates `(ecx & 0xffff0000) == 0x56470000` (failing with `mov rcx, 5; int 0x29`), invokes `0x1421ae03c`, and returns the resolved API address in `rax`:

```asm
0x1421e1a90: push     r8 / r9
0x1421e1a94: sub      rsp, 0x78
0x1421e1a98: movdqa   [rsp + 0x30], xmm0 ... xmm3
0x1421e1ab0: mov      eax, ecx
0x1421e1ab2: and      eax, 0xffff0000
0x1421e1ab7: cmp      eax, 0x56470000          ; 'VG' magic check
0x1421e1abc: jne      0x1421e1b12              ; -> mov rcx, 5; int 0x29
0x1421e1acf: lea      r9, [rip - 0x146]        ; r9 = 0x1421e1990 (PackmanHeader)
0x1421e1ae3: call     0x1421ae03c
...
0x1421e1b08: test     al, al
0x1421e1b0a: je       0x1421e1b12
0x1421e1b0c: mov      rax, qword ptr [rsp + 8]
0x1421e1b11: ret
```

### Triton Trampoline Extraction + Forwarder Reverse-Mapping

For each of the 441 trampoline slots, Triton executes the trampoline up to `call` and reads `(resolver_va, rcx, [rdx], [rdx+4])`:

```python
def triton_extract_trampoline_args(tramp_va, tramp_bytes):
    ctx = TritonContext(ARCH.X86_64)
    ctx.setConcreteMemoryAreaValue(tramp_va, tramp_bytes)
    ctx.setConcreteRegisterValue(ctx.registers.rsp, 0x2ff000)
    ctx.setConcreteRegisterValue(ctx.registers.rip, tramp_va)
    pc = tramp_va
    for _ in range(20):
        ins = Instruction(pc, tramp_bytes[pc - tramp_va : pc - tramp_va + 16])
        ctx.processing(ins)
        if ins.getDisassembly().split()[0] == "call":
            arg_ptr = ctx.getConcreteRegisterValue(ctx.registers.rdx)
            return (
                ctx.getConcreteRegisterValue(ctx.registers.rip),
                ctx.getConcreteRegisterValue(ctx.registers.rcx),
                ctx.getConcreteMemoryValue(MemoryAccess(arg_ptr, 4)),
                ctx.getConcreteMemoryValue(MemoryAccess(arg_ptr + 4, 4)),
            )
        pc = ctx.getConcreteRegisterValue(ctx.registers.rip)
```

Unicorn then calls `resolver_va(magic, &{imm0, imm1})` in the post-unpack memory context, resolving **442 / 442** slots.

**The Forwarded Export Trap:** Because Packman follows export forwarders all the way to their final implementation, 23 `KERNEL32.dll` and `USER32.dll` imports resolve to `ntdll.dll` export names that do **not** exist in `KERNEL32.dll`/`USER32.dll`:

| Canonical Import | Resolved Target via Packman |
| :--- | :--- |
| `KERNEL32.dll!HeapAlloc` / `HeapReAlloc` / `HeapSize` | `NTDLL.RtlAllocateHeap` / `RtlReAllocateHeap` / `RtlSizeHeap` |
| `KERNEL32.dll!ExitThread` | `NTDLL.RtlExitUserThread` |
| `KERNEL32.dll!InitializeCriticalSection` / `Enter` / `Leave` / `TryEnter` / `Delete` | `NTDLL.Rtl*CriticalSection` |
| `KERNEL32.dll!AddVectoredExceptionHandler` / `Remove...` | `NTDLL.Rtl*VectoredExceptionHandler` |
| `KERNEL32.dll!InitializeConditionVariable` / `Wake` / `WakeAll` | `NTDLL.Rtl*ConditionVariable` |
| `KERNEL32.dll!AcquireSRWLockExclusive` / `Release` / `TryAcquire` / `Shared` | `NTDLL.Rtl*SRWLock*` |
| `KERNEL32.dll!InitializeSListHead` | `NTDLL.RtlInitializeSListHead` |
| `KERNEL32.dll!EncodePointer` / `DecodePointer` | `NTDLL.RtlEncodePointer` / `RtlDecodePointer` |
| `USER32.dll!DefWindowProcW` | `NTDLL.NtdllDefWindowProc_W` |

Building a reverse map from each host DLL's export forwarder strings (`NTDLL.<target>` -> `<canonical_name>`) restores all 23 names automatically (`0` missing exports across all 24 DLLs).

---

## 7. PE64 Reconstruction, Packer Stripping & Windows 11 Loader Pitfalls

Turning the decrypted memory image into a clean, stripped PE64 that the Windows 11 kernel actually accepts required solving four subtle loader constraints:

### 1. ASLR Without Relocations (`0xC0000005`)
In the packed PE, `DllCharacteristics = 0x8060` (`DYNAMIC_BASE | HIGH_ENTROPY_VA | TERMINAL_SERVER_AWARE`) while `.reloc` only covers `.riot1` (`0x50` bytes). If Windows ASLR rebases the unpacked image away from `0x140000000`, every hardcoded VA in `TLS`, `LOAD_CONFIG`, and `.rdata`/`.data` faults immediately with `0xC0000005` during `ntdll!LdrpInitializeProcess`.
- **Fix:** Clear `0x0060` in `DllCharacteristics` (`0x8000`), set `IMAGE_FILE_RELOCS_STRIPPED` (`0x0001`) in `FileHeader.Characteristics`, and zero `IMAGE_DIRECTORY_ENTRY_BASERELOC`.

### 2. Unwrapping 430 Wwise Exports
`IMAGE_DIRECTORY_ENTRY_EXPORT` in `.riot0` exports 430 `AK::SoundEngine` symbols, 423 of which point into `.riot1` (`0x02a9e590`+) as 5-byte `E9 rel32` jumps:

```asm
0x142a9e590: jmp 0x1414bb9c0    ; ??0ReadBytesMem@AK@@QEAA@PEBXH@Z
0x142a9e5a0: jmp 0x1414bb9e0    ; ??0ReadBytesMem@AK@@QEAA@XZ
0x142a9e5b0: jmp 0x1414bbf20    ; ??0ReadBytesSkip@AK@@QEAA@PEBXH@Z
```

Unwrapping all 423 `E9` targets directly into `.text` and emitting a clean `IMAGE_EXPORT_DIRECTORY` inside `.idata` removes the last dependency on `.riot1`.

### 3. Recovering the Real `_tls_index` (`0x141d941d8`)
Packman redirected `TLS.AddressOfIndex` to `0x142136098` inside `.riot0`. Disassembling original TLS Callback 0 (`0x1417c00d8`) immediately reveals where the game's actual `_tls_index` lives:

```asm
0x1417c00e7: mov      ecx, dword ptr [rip + 0x5d40eb] ; 0x1417c00ed + 0x5d40eb = 0x141d941d8 (.data)
0x1417c00ed: mov      rax, qword ptr gs:[0x58]        ; TEB->ThreadLocalStoragePointer
0x1417c00fc: mov      rdx, qword ptr [rax + rcx*8]
```

Restoring `TLS.AddressOfIndex = 0x141d941d8` drops the final dependency on `.riot0`.

### 4. The `LOAD_CONFIG + 0x100` (`VolatileMetadataPointer`) Kernel Rejection
After stripping `.riot2`, `.toir`, `.riot0`, `.riot1`, and `.reloc` (~12.34 MB removed), `SizeOfImage` shrinks from `0x2afd000` to `0x1f3d000`. Auditing `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG` (`0x01b17610`, size `0x140`) caught a fatal dangling pointer:

```text
LOAD_CONFIG +0x058 (SecurityCookie)          : 0x0000000141c9cac0 [OK]
LOAD_CONFIG +0x070 (GuardCFCheckFunctionPtr) : 0x000000014185ae90 [OK]
LOAD_CONFIG +0x078 (GuardCFDispatchFuncPtr)  : 0x000000014185aea0 [OK]
LOAD_CONFIG +0x100 (VolatileMetadataPointer) : 0x000000014218fa70 [OUT_OF_IMAGE -> RVA 0x218fa70 >= 0x1f3d000!]
```

When `ntoskrnl!MiParseImageLoadConfig` sees a non-zero `VolatileMetadataPointer` pointing past `SizeOfImage`, the Windows kernel rejects `NtCreateSection(SEC_IMAGE)` before a process is even created. Zeroing out-of-image pointers in `LOAD_CONFIG` and patching the remaining 4 stale packed TLS callback pointers in `.rdata` fixed this completely—`CreateFileMappingW(..., PAGE_READONLY | SEC_IMAGE)` immediately returned a valid section handle with `last_error = 0`.

---

## 8. Final Verification & Metrics

| Metric | Packed PE | Unpacked & Trimmed PE |
| :--- | :---: | :---: |
| File Size | `44,095,936` bytes | `31,764,480` bytes (**-12.34 MB**) |
| Sections | 13 (5 Packman sections) | 9 (clean game sections + `.idata`) |
| `SizeOfImage` | `0x2afd000` | `0x1f3d000` |
| `.text` / `.rdata` / `.data` / `.pdata` Entropy | `8.000 / 8.000 / 7.999 / 8.000` | `6.565 / 5.805 / 4.380 / 6.776` |
| EntryPoint RVA | `0x021e1a0c` (`.riot1`) | `0x017bf6e4` (`mainCRTStartup`) |
| IAT / Imports | `.riot0` + 441 trampolines | 24 DLLs, 442/442 direct (`0` missing) |
| Exports | `.riot0` + 423 `.riot1` stubs | `.idata`, 430/430 direct into `.text` |
| Exception Directory | `.riot0` | `.pdata` (123,033 valid `RUNTIME_FUNCTION`s) |
| TLS Directory | `.riot0` + `.riot1` wrappers | `.idata`, real `_tls_index = 0x141d941d8`, CBs `0x1417c00d8` & `0x1417c0150` |
| Kernel `SEC_IMAGE` Mapping | — | `CreateFileMappingW` `last_error = 0`, `CheckSum = True` |

The full Python pipeline (`Triton` + `Unicorn` + `pefile`) runs deterministically in under 2 minutes with zero native execution and zero kernel debugging, producing a clean, stripped PE64 ready for IDA Pro, Ghidra, or Binary Ninja.
