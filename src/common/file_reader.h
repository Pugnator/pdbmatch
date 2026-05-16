#ifndef PDBMATCH_COMMON_FILE_READER_H
#define PDBMATCH_COMMON_FILE_READER_H

#include <cstdint>
#include <string>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace pdbmatch {

enum class FileType {
    Unknown,
    PE,
    PDB
};

class FileReader {
public:
    FileReader();
    ~FileReader();

    // Non-copyable
    FileReader(const FileReader&) = delete;
    FileReader& operator=(const FileReader&) = delete;

    bool open(const std::wstring& path, bool writable = false);
    void close();
    bool is_open() const;

    uint64_t size() const;

    // Read 'count' bytes at 'offset' into 'buffer'.
    // Returns false if offset+count exceeds file size or read fails.
    bool read_at(uint64_t offset, void* buffer, uint32_t count) const;

    // Write 'count' bytes from 'buffer' at 'offset'.
    // Returns false if offset+count exceeds file size or write fails.
    bool write_at(uint64_t offset, const void* buffer, uint32_t count);

    // Detect file type by reading magic bytes
    static FileType detect_type(const std::wstring& path);

private:
    HANDLE   handle_;
    uint64_t size_;
};

} // namespace pdbmatch

#endif // PDBMATCH_COMMON_FILE_READER_H
