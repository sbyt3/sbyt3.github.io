---
title: "Dissecting Riot Packman: Autonomous x64 Unpacking with Triton & Unicorn"
date: 2026-12-27 18:00:00 +0300
categories: [Reverse Engineering, Unpacking]
tags: [windows-internals, pe64, unicorn, triton, packman, iat-reconstruction]
---

Riot's **Packman** protector (used on `League of Legends.exe`) is not a traditional compressor like UPX or a full-function VM like VMProtect. Instead, it combines **in-place section encryption**, heavily obfuscated control flow (spaghetti CFG with opaque predicates), direct `ntdll` anti-debug syscalls, `PEB->ApiSetMap`-backed dynamic import resolution, and trampoline-based IAT redirection.

In this write-up, we dissect Packman's internals without ever executing the target natively. Using **Triton** (symbolic execution + Z3/SMT) and **Unicorn** (concrete x86-64 emulation), we recover the OEP and original TLS callbacks, bypass every anti-debug syscall, de-trampoline all 442 IAT slots, unwrap 430 Wwise exports, strip ~12.34 MB of packer sections, and rebuild a clean PE64 image that passes Windows kernel `SEC_IMAGE` validation (`MiCreateImageFileMap`).

---

## 1. Static Reconnaissance: PE64 Layout & Entropy

The target x64 PE32+ binary (`ImageBase = 0x140000000`, `SizeOfImage = 0x2afd000`, file size `44,095,936` bytes) has all four core game sections encrypted **in-place** at 8.000 entropy, with Packman appended as five extra sections at the tail of the image:

| Section | VirtualAddress | VirtualSize | RawSize | Packed Entropy | Role |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `.text` | `0x00001000` | `0x01858268` | `0x01859000` | `8.000` | Encrypted game code |
| `.rdata` | `0x0185a000` | `0x0041836a` | `0x00419000` | `8.000` | Encrypted read-only data + original IAT |
| `.data` | `0x01c73000` | `0x00122fa4` | `0x00031000` | `7.999` | Encrypted globals + `.bss` |
| `.pdata` | `0x01d96000` | `0x0016872c` | `0x00169000` | `8.000` | Encrypted `RUNTIME_FUNCTION` table (123,033 entries) |
| `.riot2` | `0x01f32000` | `0x000401ac` | `0x00041000` | `0.000` | Zeroed reserved region |
| `.toir` | `0x01f73000` | `0x00001000` | `0x00001000` | `0.013` | Packman metadata header |
| `.riot0` | `0x01f74000` | `0x0022f000` | `0x0022f000` | `6.858` | `VG` header, IAT mapping records, redirected directories |
| `.riot1` | `0x021a3000` | `0x00919000` | `0x00919000` | `6.621` | Obfuscated unpacker, TLS/Export stubs, IAT trampolines |
| `.reloc` | `0x02abc000` | `0x00041000` | `0x00041000` | `0.004` | 60 bytes of `.riot1`-only relocations |

Key observation: Packman does not compress `.text`/`.rdata`/`.data`/`.pdata`—their raw sizes on disk already match their decrypted sizes. Meanwhile, `IMAGE_DIRECTORY_ENTRY_IMPORT` (`0x02147a7e`), `EXPORT` (`0x021360b8`), `EXCEPTION` (`0x01f74138`), and `TLS` (`0x02136070`) are all redirected into `.riot0`.

---

## 2. Entry Stub, Packman Header & TLS Wrappers (Triton)

`AddressOfEntryPoint` points to `0x1421e1a0c` inside `.riot1`:

```asm
0x1421e1a0c: push     rbx
0x1421e1a0d: push     rcx
0x1421e1a0e: push     rdx
0x1421e1a0f: push     r8
0x1421e1a11: push     r9
0x1421e1a13: sub      rsp, 0x20
0x1421e1a17: lea      rbx, [rip - 0x8e]        ; rbx = 0x1421e1990 (Packman header)
0x1421e1a1e: mov      r8, rbx
0x1421e1a21: call     0x1421c83eb              ; Packman init & decryptor
0x1421e1a26: add      rsp, 0x20
0x1421e1a2a: pop      r9
0x1421e1a2c: pop      r8
0x1421e1a2e: pop      rdx
0x1421e1a2f: pop      rcx
0x1421e1a30: test     eax, eax
0x1421e1a32: je       0x1421e1a50              ; abort if eax == 0
0x1421e1a34: cmp      eax, 0xd4494e49          ; 'INI' magic
0x1421e1a39: je       0x1421e1a50              ; abort if eax == 0xd4494e49
0x1421e1a3b: movsxd   rax, dword ptr [rbx + 0x28]
0x1421e1a3f: lea      rax, [rax + rbx]         ; 0x1421e1990 - 0x26d990 = 0x141f74000 (.riot0)
0x1421e1a43: mov      rax, qword ptr [rax + 0x10] ; runtime ImageBase
0x1421e1a47: mov      ebx, dword ptr [rbx + 0x5c] ; OEP RVA = 0x017bf6e4
0x1421e1a4a: add      rax, rbx
0x1421e1a4d: pop      rbx
0x1421e1a4e: jmp      rax                      ; -> 0x1417bf6e4 (OEP)
```

From the Packman header at `0x1421e1990`:
- `+0x28`: `-0x26d990` (signed `int32` delta to `.riot0` `0x141f74000`, which begins with the `VG` signature)
- `+0x5c`: `0x017bf6e4` (Original Entry Point RVA)
- `+0x60`: `0x0000000140000000` (Original `ImageBase`)

Both TLS callbacks in `IMAGE_DIRECTORY_ENTRY_TLS` (`0x142a9e510` and `0x142a9e550`) follow the same wrapper pattern—invoking `0x1421e1a60` and tail-jumping directly into `.text`:

```asm
0x142a9e510: push     rcx / rdx / r8
0x142a9e514: sub      rsp, 0x20
0x142a9e518: call     0x1421e1a60
...
0x142a9e533: jmp      0x1417c00d8              ; Original TLS Callback[0]
```

Running this entry stub and both TLS wrappers through **Triton** (symbolizing `eax` after stepping over `call 0x1421c83eb` and querying Z3 for `ZF == 1`) automatically recovers:
- Abort guard values: `['0x0', '0xd4494e49']`
- OEP: `0x00000001417bf6e4` (`RVA 0x017bf6e4`)
- Original TLS callbacks: `0x1417c00d8` and `0x1417c0150`

---

## 3. Anti-Debug Syscalls, Section Decryption & Unicorn Emulation

Entering `0x1421c83eb -> 0x142266b32`, Packman runs heavily flattened/obfuscated x64 code that walks `gs:[0x60]` (`PEB->Ldr->InLoadOrderModuleList`) to locate `ntdll.dll` and resolve its exports and syscall stubs directly.

During concrete emulation in Unicorn, Packman executes the following initialization sequence:

1. **VEH Registration:** `ntdll!RtlAddVectoredExceptionHandler(1, 0x1421d1290)`
2. **Working Buffers:** `ZwAllocateVirtualMemory` (`0x7000`, `0x1000`, `0x322000` bytes) for internal decryption state.
3. **Process Hardening:**
   - `NtSetInformationProcess(-1, 0x28, ...)` (`ProcessInstrumentationCallback`)
   - `NtCreateThreadEx` (watchdog thread)
4. **Anti-Debug Syscalls** (any failure triggers `int 0x29` / `__fastfail(0x41444229)`):
   - `NtQuerySystemInformation(0x23)` (`SystemKernelDebuggerInformation`): must return `{0x00, 0x01}` (`KernelDebuggerEnabled = 0, KernelDebuggerNotPresent = 1`), otherwise `int 0x29` fires at `0x1424a4d06`.
   - `NtQuerySystemInformation(0x95)` (`SystemKernelDebuggerInformationEx`): 3-byte output buffer must be zeroed, otherwise `int 0x29` fires at `0x14234989e`.
   - `NtQuerySystemInformation(0xa3)` (`SystemKernelDebuggerFlags`): `0x00`.
   - `NtQueryInformationProcess(-1, 0x7)` (`ProcessDebugPort` -> `0`) and `0x1e` (`ProcessDebugObjectHandle` -> `STATUS_PORT_NOT_SET = 0xC0000353`).
5. **In-Place Section Decryption (`1,172` calls to `NtProtectVirtualMemory`):**
   - `.text` (`0x140001000`, size `0x1859000`) -> `PAGE_READWRITE` -> decrypt -> `PAGE_EXECUTE_READ`
   - `.rdata` (`0x14185aec8`+, intentionally skipping the IAT region `0x185a000..0x185aec8`)
   - `.data` and `.pdata` decrypted page by page.
6. **Directory Scan & Dynamic DLL Loading (`LdrLoadDll` + `ApiSetMap`):**
   - `NtCreateFile('\SystemRoot\System32')` + `NtQueryDirectoryFile(FileDirectoryInformation)` enumerates available DLLs. If required modules (including the game-specific `rpatch.dll`) are missing, Packman aborts via `RaiseException(0xe056474e /* 'VGN' */, 0xc0000025, 4, [0xd4494e49, -8, 0xe0000135, 0x56470107])`.
   - `ntdll!LdrLoadDll` loads 25+ DLLs (`dinput8`, `xinput1_4`, `d3d11`, `dxgi`, `rpatch`, `advapi32`, `crypt32`, `ole32`, `combase`, `user32`, `ws2_32`, etc.).
   - Forwarded exports (`api-ms-win-*`) in `advapi32.dll`, `ole32.dll`, and `kernel32.dll` require `PEB->ApiSetMap` (`PEB + 0x68`).

By mapping the real Windows `.apiset` section (`172,032` bytes) from `C:\Windows\System32\apisetschema.dll` into `PEB + 0x68` and dynamically linking each `LdrLoadDll`-loaded DLL into `PEB->Ldr`, Unicorn runs cleanly all the way to the OEP at `0x1417bf6e4`:

```asm
0x1417bf6e4: sub      rsp, 0x28
0x1417bf6e8: call     0x1417c0510    ; __security_init_cookie
0x1417bf6ed: add      rsp, 0x28
0x1417bf6f1: jmp      0x1417bf568    ; __scrt_common_main_seh
```

The decrypted CodeView Debug Directory also cleanly reveals the original PDB path:
`T:\p4\tmp\x64-Public-Game\LoL\RiotLoL_Client\League of Legends.pdb`.

---

## 4. IAT Trampoline Architecture & Triton + Unicorn De-Trampolining

Upon reaching OEP, the original IAT region at the start of `.rdata` (`0x0185a000 .. 0x0185ae88`, 24 ASCII-sorted DLL blocks, `442` slots) is populated not with raw Windows API addresses, but with `0x40`-byte trampolines inside `.riot1`.

For example, `0x0185a560` (`GetCurrentProcessId`) points to `0x142aa2ec0`:

```asm
0x142aa2ec0: push     rcx
0x142aa2ec1: push     rdx
0x142aa2ec2: sub      rsp, 0x38
0x142aa2ec6: xor      ecx, ecx
0x142aa2ec8: lea      rdx, [rsp + 0x28]
0x142aa2ecd: mov      dword ptr [rdx], 0x1460       ; .riot0 table offset
0x142aa2ed3: mov      dword ptr [rdx + 4], 0x22a0   ; delta / key
0x142aa2eda: mov      ecx, 0x56470004               ; 'VG' resolver magic
0x142aa2edf: call     0x1421e1a90                   ; Packman IAT resolver
0x142aa2ee4: add      rsp, 0x38
0x142aa2ee8: pop      rdx
0x142aa2ee9: pop      rcx
0x142aa2eea: jmp      rax                           ; -> real API
```

Inside `.riot0`, `0x213d3b8 + imm0` indexes a `0x18`-byte record (`iat_rva, flags=7, hash1, hash2, trampoline_rva, delta`). Once Packman completes initialization, the first 8 bytes of each record hold the resolved API pointer, which `0x1421e1a90` returns in `RAX`.

Rather than manually reversing the hashing scheme, we combine **Triton + Unicorn**:
1. **Triton** executes each trampoline up to `call 0x1421e1a90` and extracts `(resolver_va, magic, imm0, imm1)` directly from concrete register/memory state.
2. **Unicorn** invokes `0x1421e1a90(magic, &{imm0, imm1})` in the live post-unpack emulator context and maps the returned `RAX` back to `(DLL, export_name/ordinal)`.
3. **Export Forwarder Reverse-Mapping:** Packman resolves forwarded exports all the way to their final target (e.g. `KERNEL32.dll!HeapAlloc -> ntdll!RtlAllocateHeap`, `USER32.dll!DefWindowProcW -> ntdll!NtdllDefWindowProc_W`). Without reversing these 23 forwarders, the rebuilt PE fails import resolution. Parsing each DLL's export forwarder table maps all 23 back to their canonical `KERNEL32`/`USER32` export names (`442/442` verified, `0` missing).

---

## 5. PE64 Reconstruction, Section Stripping & Windows Loader Pitfalls

Dumping decrypted sections and fixing `AddressOfEntryPoint` is not enough for Windows 11's PE loader (`ntoskrnl!MiCreateImageFileMap` + `ntdll!LdrpInitializeProcess`). Four real-world pitfalls had to be resolved:

1. **ASLR Without Relocations (`0xC0000005`):**
   `DllCharacteristics` still had `DYNAMIC_BASE | HIGH_ENTROPY_VA` (`0x8060`), while `.reloc` only contained 60 bytes for `.riot1`. When ASLR rebased the image away from `0x140000000`, every absolute pointer in `TLS`, `LOAD_CONFIG`, and `.rdata`/`.data` faulted immediately during loader init. Fix: clear `0x0060` in `DllCharacteristics`, set `IMAGE_FILE_RELOCS_STRIPPED` (`0x0001`), and zero `IMAGE_DIRECTORY_ENTRY_BASERELOC`.
2. **Unwrapping 430 Wwise Exports:**
   `IMAGE_DIRECTORY_ENTRY_EXPORT` in `.riot0` exported 430 `AK::SoundEngine` symbols, 423 of which pointed to 5-byte `E9 rel32` stubs in `.riot1` (`0x02a9e590+`). Unwrapping every `E9` target straight into `.text` and rebuilding `IMAGE_EXPORT_DIRECTORY` inside `.idata` removed the last dependency on `.riot1`.
3. **Restoring the Real `_tls_index`:**
   Packman redirected `TLS.AddressOfIndex` to `0x142136098` inside `.riot0`. Disassembling original TLS Callback 0 (`0x1417c00d8`) reveals the game's real `_tls_index` in `.data`:
   ```asm
   0x1417c00e7: mov ecx, dword ptr [rip + 0x5d40eb] ; 0x141d941d8 (.data)
   0x1417c00ed: mov rax, qword ptr gs:[0x58]
   ```
   Restoring `TLS.AddressOfIndex = 0x141d941d8` eliminates the final dependency on `.riot0`.
4. **`LOAD_CONFIG + 0x100` (`VolatileMetadataPointer`) Rejection:**
   After stripping `.riot2`, `.toir`, `.riot0`, `.riot1`, and `.reloc` (~12.34 MB removed), `SizeOfImage` shrinks from `0x2afd000` to `0x1f3d000`. However, `LOAD_CONFIG + 0x100` (`RVA 0x1b17710`) still held `0x14218fa70` (`RVA 0x218fa70 >= SizeOfImage`), causing `ntoskrnl!MiParseImageLoadConfig` to reject the image before process creation. Zeroing out-of-image pointers in `LOAD_CONFIG` and patching the remaining packed TLS pointers in `.rdata` resolved this—`CreateFileMappingW(..., PAGE_READONLY | SEC_IMAGE)` immediately succeeded with `last_error = 0`.

---

## 6. Before vs. After

| Metric | Packed PE | Unpacked & Trimmed PE |
| :--- | :---: | :---: |
| File Size | `44,095,936` bytes | `31,764,480` bytes (-12.34 MB) |
| Sections | 13 (5 Packman sections) | 9 (clean game sections + `.idata`) |
| `.text` / `.rdata` / `.data` / `.pdata` Entropy | `8.000 / 8.000 / 7.999 / 8.000` | `6.565 / 5.805 / 4.380 / 6.776` |
| EntryPoint RVA | `0x021e1a0c` (`.riot1`) | `0x017bf6e4` (`mainCRTStartup`) |
| IAT / Imports | `.riot0` + 441 trampolines | 24 DLLs, 442/442 direct (`0` missing) |
| Exports | `.riot0` + 423 `.riot1` stubs | `.idata`, 430/430 direct into `.text` |
| Exception Directory | `.riot0` | `.pdata` (123,033 valid `RUNTIME_FUNCTION`s) |
| Kernel `SEC_IMAGE` Validation | — | `CreateFileMappingW` `last_error = 0`, `CheckSum = True` |

The entire pipeline runs deterministically in Python (`Triton` + `Unicorn` + `pefile`) with zero native code execution, zero kernel debugging, and outputs a clean PE64 binary ready for IDA Pro, Ghidra, or Binary Ninja.
