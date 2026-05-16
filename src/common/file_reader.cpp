#include "common/file_reader.h"
#include <cstring>

namespace pdbmatch {

static const char MSF_MAGIC[] = "Microsoft C/C++ MSF 7.00\r\n\x1a\x44\x53\0\0\0";
static const uint32_t MSF_MAGIC_SIZE = 32;

FileReader::FileReader()
    : handle_(INVALID_HANDLE_VALUE)
    , size_(0)
{
}

FileReader::~FileReader() {
    close();
}

bool FileReader::open(const std::wstring& path, bool writable) {
    close();

    DWORD access = GENERIC_READ;
    if (writable) {
        access |= GENERIC_WRITE;
    }

    handle_ = CreateFileW(
        path.c_str(),
        access,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    if (handle_ == INVALID_HANDLE_VALUE) {
        return false;
    }

    LARGE_INTEGER li;
    if (!GetFileSizeEx(handle_, &li)) {
        close();
        return false;
    }
    size_ = static_cast<uint64_t>(li.QuadPart);
    return true;
}

void FileReader::close() {
    if (handle_ != INVALID_HANDLE_VALUE) {
        CloseHandle(handle_);
        handle_ = INVALID_HANDLE_VALUE;
    }
    size_ = 0;
}

bool FileReader::is_open() const {
    return handle_ != INVALID_HANDLE_VALUE;
}

uint64_t FileReader::size() const {
    return size_;
}

bool FileReader::read_at(uint64_t offset, void* buffer, uint32_t count) const {
    if (handle_ == INVALID_HANDLE_VALUE) return false;
    if (count == 0) return true;

    // Overflow check: offset + count must not wrap and must not exceed file size
    if (offset > size_ || count > size_ - offset) {
        return false;
    }

    LARGE_INTEGER li;
    li.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(handle_, li, NULL, FILE_BEGIN)) {
        return false;
    }

    DWORD bytes_read = 0;
    if (!ReadFile(handle_, buffer, count, &bytes_read, NULL)) {
        return false;
    }
    return bytes_read == count;
}

bool FileReader::write_at(uint64_t offset, const void* buffer, uint32_t count) {
    if (handle_ == INVALID_HANDLE_VALUE) return false;
    if (count == 0) return true;

    // Overflow check
    if (offset > size_ || count > size_ - offset) {
        return false;
    }

    LARGE_INTEGER li;
    li.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(handle_, li, NULL, FILE_BEGIN)) {
        return false;
    }

    DWORD bytes_written = 0;
    if (!WriteFile(handle_, buffer, count, &bytes_written, NULL)) {
        return false;
    }
    return bytes_written == count;
}

FileType FileReader::detect_type(const std::wstring& path) {
    HANDLE h = CreateFileW(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    if (h == INVALID_HANDLE_VALUE) {
        return FileType::Unknown;
    }

    uint8_t header[MSF_MAGIC_SIZE];
    DWORD bytes_read = 0;
    BOOL ok = ReadFile(h, header, MSF_MAGIC_SIZE, &bytes_read, NULL);
    CloseHandle(h);

    if (!ok || bytes_read < 2) {
        return FileType::Unknown;
    }

    // Check MSF magic (PDB)
    if (bytes_read == MSF_MAGIC_SIZE &&
        std::memcmp(header, MSF_MAGIC, MSF_MAGIC_SIZE) == 0) {
        return FileType::PDB;
    }

    // Check MZ (PE)
    if (header[0] == 'M' && header[1] == 'Z') {
        return FileType::PE;
    }

    return FileType::Unknown;
}

} // namespace pdbmatch
