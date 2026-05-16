#ifndef PDBMATCH_DUMP_MINIDUMP_READER_H
#define PDBMATCH_DUMP_MINIDUMP_READER_H

#include <string>

namespace pdbmatch {

enum class DumpExtractResult {
    OK,
    FileError,
    NotMinidump,
    ModuleNotFound,
    MemoryNotFound,
    Malformed
};

// Extract a PE module image from a full memory dump, reconstructing file layout.
// module_name: base filename to match, case-insensitive (e.g. L"pdbmatch.exe")
// output_path: where to write the reconstructed PE file
DumpExtractResult extract_module_from_dump(
    const std::wstring& dump_path,
    const std::wstring& module_name,
    const std::wstring& output_path);

} // namespace pdbmatch

#endif // PDBMATCH_DUMP_MINIDUMP_READER_H
