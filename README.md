# pdbmatch — User Guide

We all know that kind of issue: you have a crash dump but the required PDB is missing, lost, or you only have a PDB from a different build. Without matching symbols, Visual Studio and WinDbg refuse to load the file. **pdbmatch** solves this by patching the PDB identity to match the executable from the dump.

---

## Background

When an executable is built, the linker embeds a unique identifier (GUID + Age) into both the EXE and the PDB. Debuggers use this to verify they match before loading symbols. Even a recompile of identical source produces a different GUID, so any mismatch blocks symbol loading.

**pdbmatch** reads the GUID and Age from the executable (or an image extracted from a dump) and writes them into the PDB, making the debugger accept it.

> **Note:** This approach is most useful when you have a PDB from a close build (same source, different link) and need to at least partially inspect a crash dump. The symbol offsets may not be 100% accurate if code was actually changed.

---

## Building

pdbmatch is a Windows C++11 project built with CMake and MSVC.

```cmd
cmake -B build -S .
cmake --build build --config Release
```

The resulting binary is `build/Release/pdbmatch.exe`.

---

## Commands

| Command | Arguments | Description |
| --- | --- | --- |
| `--check` | `<executable> <pdb>` | Show debug info for both files and report whether they match |
| `--patch` | `<executable> <pdb>` | Patch PDB identity to match the executable. Creates a `.bak` backup first |
| `--extract` | `<dump> <module_name> <output.exe>` | Extract a PE module image from a full memory dump |
| `--version` | | Print version |
| `--help` | | Print usage |

File arguments to `--check` and `--patch` are order-independent — pdbmatch detects PE vs PDB by content.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success / Match |
| 1 | Mismatch (`--check` only) |
| 2 | Invalid arguments |
| 3 | Parse or I/O error |
| 4 | Unsupported format |

---

## Scenario 1: Check whether a PDB matches an executable

```cmd
pdbmatch --check myapp.exe myapp.pdb
```

Example output when the PDB Age is out of sync with the executable (ILTCG incremented the DBI stream Age without updating the PE record):

```
Executable: pdbmatch.exe
Debug info file: pdbmatch.pdb

Executable:
TimeDateStamp: 6a05c3b6
Debug info: 2 ( CodeView )
TimeStamp: 6a05c3b6  Characteristics: 0  MajorVer: 0  MinorVer: 0
Size: 76  RVA: 00006f60  FileOffset: 00005760
CodeView format: RSDS
Signature: {6b819250-29a3-4d3f-9aa7-3c7a207c74c1}  Age: 1
PdbFile: C:\git\automation_tools\pdbmatch\build\pdbmatch.pdb
Debug info: 12 ( Unknown )
TimeStamp: 6a05c3b6  Characteristics: 0  MajorVer: 0  MinorVer: 0
Size: 20  RVA: 00006fac  FileOffset: 000057ac
Debug info: 13 ( ILTCG )
TimeStamp: 6a05c3b6  Characteristics: 0  MajorVer: 0  MinorVer: 0
Size: 720  RVA: 00006fc0  FileOffset: 000057c0

Debug information file:
Format: PDB 7.00
Signature: {6b819250-29a3-4d3f-9aa7-3c7a207c74c1}  Age: 2

Result: Mismatched
```

Example output when fully matched:

```
Executable: pdbmatch.exe
Debug info file: pdbmatch.pdb

Executable:
TimeDateStamp: 6a05c3b6
Debug info: 2 ( CodeView )
TimeStamp: 6a05c3b6  Characteristics: 0  MajorVer: 0  MinorVer: 0
Size: 76  RVA: 00006f60  FileOffset: 00005760
CodeView format: RSDS
Signature: {6b819250-29a3-4d3f-9aa7-3c7a207c74c1}  Age: 1
PdbFile: C:\git\automation_tools\pdbmatch\build\pdbmatch.pdb
Debug info: 12 ( Unknown )
TimeStamp: 6a05c3b6  Characteristics: 0  MajorVer: 0  MinorVer: 0
Size: 20  RVA: 00006fac  FileOffset: 000057ac
Debug info: 13 ( ILTCG )
TimeStamp: 6a05c3b6  Characteristics: 0  MajorVer: 0  MinorVer: 0
Size: 720  RVA: 00006fc0  FileOffset: 000057c0

Debug information file:
Format: PDB 7.00
Signature: {6b819250-29a3-4d3f-9aa7-3c7a207c74c1}  Age: 1

Result: Matched
```

---

## Scenario 2: Patch a PDB to match an executable

```cmd
pdbmatch --patch myapp.exe myapp.pdb
```

- A backup is created at `myapp.pdb.bak` before any changes are made.
- Both the PDB Info stream (Stream 1) and the DBI stream (Stream 3) Ages are updated — required for Visual Studio to accept the file.
- Output is `PATCHED` on success, or `MATCH` if no patching was needed.

---

## Scenario 3: Working from a crash dump

When you only have a dump (no original binary), use `--extract` to reconstruct the PE from dump memory first, then patch the PDB.

**Step 1 — Extract the module image from the dump**

```cmd
pdbmatch --extract crash.dmp myapp.exe C:\work\myapp_from_dump.exe
```

The module name is matched case-insensitively against the basename stored in the dump's module list. The output is a reconstructed on-disk PE layout (file offsets, not virtual addresses).

**Step 2 — Confirm the mismatch**

```cmd
pdbmatch --check C:\work\myapp_from_dump.exe myapp.pdb
```

**Step 3 — Patch the PDB**

```cmd
pdbmatch --patch C:\work\myapp_from_dump.exe myapp.pdb
```

**Step 4 — Load the dump in Visual Studio or WinDbg**

Point the symbol path to the directory containing the patched `myapp.pdb`. The debugger should now accept it.

> **Warning — Full memory dumps only.** `--extract` requires a dump collected with full memory (e.g. `procdump -ma ...`). Mini-dumps do not contain the complete module image.

---

## Collecting a full dump with ProcDump

```cmd
procdump -ma -t -x C:\dumps myapp.exe [args]
```

| Flag | Meaning |
| --- | --- |
| `-ma` | Full memory dump |
| `-t` | Dump on process termination |
| `-x <dir> <exe> [args]` | Launch process, monitor, dump on exit or exception |

---

## Technical notes

- **GUID matching** — The debugger compares the GUID and Age in the PE's RSDS CodeView record against Stream 1 (PDB Info) and Stream 3 (DBI) in the PDB. All three must agree. MSVC's ILTCG can produce PDBs where Stream 3 Age is ahead of the PE Age; pdbmatch patches both.
- **Backup** — `--patch` always creates `<pdb>.bak` before writing. If the backup cannot be created, the PDB is left untouched.
- **Extracted PE differences** — The reconstructed binary will differ from the on-disk original in runtime-modified pages (relocated code, patched IAT, etc.). This is normal and does not affect GUID/Age matching.

---

## Project layout

```
src/
  main.cpp              Command dispatch and output formatting
  common/               File I/O, GUID formatting, error codes
  pe/                   PE parser (debug directory, CodeView RSDS)
  pdb/                  MSF parser, PDB Info stream
  patch/                PDB identity patcher (Info + DBI streams)
  dump/                 Minidump reader and module image extractor
```
