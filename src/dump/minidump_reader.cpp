#include "dump/minidump_reader.h"
#include "common/file_reader.h"

#include <cstring>
#include <vector>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace pdbmatch {

// ---------------------------------------------------------------------------
// Minidump structures (defined manually to avoid dbghelp dependency)
// ---------------------------------------------------------------------------
#pragma pack(push, 1)

struct MdmpHeader {
    uint32_t signature;         // 0x504D444D = 'MDMP'
    uint16_t version;
    uint16_t impl_version;
    uint32_t num_streams;
    uint32_t stream_dir_rva;
    uint32_t checksum;
    uint32_t timestamp;
    uint64_t flags;
};

struct MdmpDirectory {
    uint32_t stream_type;
    uint32_t data_size;
    uint32_t rva;
};

struct MdmpLocationDescriptor {
    uint32_t data_size;
    uint32_t rva;
};

// VS_FIXEDFILEINFO is 52 bytes
struct MdmpModule {
    uint64_t             base_of_image;
    uint32_t             size_of_image;
    uint32_t             checksum;
    uint32_t             time_date_stamp;
    uint32_t             module_name_rva;
    uint8_t              version_info[52]; // VS_FIXEDFILEINFO
    MdmpLocationDescriptor cv_record;
    MdmpLocationDescriptor misc_record;
    uint64_t             reserved0;
    uint64_t             reserved1;
};

struct MdmpMemoryDescriptor64 {
    uint64_t start;
    uint64_t size;
};

#pragma pack(pop)

static const uint32_t MDMP_SIGNATURE       = 0x504D444D; // 'MDMP'
static const uint32_t STREAM_MODULE_LIST   = 4;
static const uint32_t STREAM_MEMORY64_LIST = 9;

// ---------------------------------------------------------------------------
// Helper: case-insensitive wide basename comparison
// ---------------------------------------------------------------------------
static std::wstring wide_basename_lower(const std::wstring& path) {
    size_t sep = path.find_last_of(L"\\/");
    std::wstring base = (sep != std::wstring::npos) ? path.substr(sep + 1) : path;
    for (wchar_t& c : base) c = static_cast<wchar_t>(towlower(c));
    return base;
}

// ---------------------------------------------------------------------------
// Helper: reconstruct a PE file from a memory image buffer
//   mem_base: virtual address of the first byte of `image`
//   image:    raw memory bytes of the loaded module
//   image_size: length of `image`
//   output_path: file to create
// ---------------------------------------------------------------------------
static bool reconstruct_pe(const uint8_t* image, uint32_t image_size,
                            const std::wstring& output_path)
{
    // Validate MZ
    if (image_size < 64) return false;
    if (image[0] != 'M' || image[1] != 'Z') return false;

    uint32_t pe_off;
    memcpy(&pe_off, image + 60, 4);
    if (pe_off + 24 > image_size) return false;
    if (memcmp(image + pe_off, "PE\0\0", 4) != 0) return false;

    uint32_t coff_off = pe_off + 4;
    uint16_t num_sections, size_opt;
    memcpy(&num_sections, image + coff_off + 2, 2);
    memcpy(&size_opt,     image + coff_off + 16, 2);

    uint32_t opt_off = coff_off + 20;
    if (opt_off + 64 > image_size) return false;

    uint32_t size_of_headers;
    memcpy(&size_of_headers, image + opt_off + 60, 4);
    if (size_of_headers == 0 || size_of_headers > image_size) return false;

    uint32_t section_table_off = opt_off + size_opt;

    // Determine output file size
    uint32_t file_size = size_of_headers;
    for (uint16_t s = 0; s < num_sections; ++s) {
        uint32_t sec_off = section_table_off + s * 40u;
        if (sec_off + 40 > image_size) break;
        uint32_t ptr_raw, size_raw;
        memcpy(&size_raw, image + sec_off + 16, 4);
        memcpy(&ptr_raw,  image + sec_off + 20, 4);
        if (ptr_raw + size_raw > file_size)
            file_size = ptr_raw + size_raw;
    }

    // Build output buffer (zero-filled)
    std::vector<uint8_t> out_buf(file_size, 0);

    // Copy headers
    memcpy(out_buf.data(), image, size_of_headers);

    // Copy each section from its virtual location in memory to its file offset
    for (uint16_t s = 0; s < num_sections; ++s) {
        uint32_t sec_off = section_table_off + s * 40u;
        if (sec_off + 40 > image_size) break;

        uint32_t virt_size, virt_addr, size_raw, ptr_raw;
        memcpy(&virt_size, image + sec_off + 8,  4);
        memcpy(&virt_addr, image + sec_off + 12, 4);
        memcpy(&size_raw,  image + sec_off + 16, 4);
        memcpy(&ptr_raw,   image + sec_off + 20, 4);

        if (ptr_raw == 0 || size_raw == 0) continue;
        if (ptr_raw + size_raw > file_size) continue;
        if (virt_addr + size_raw > image_size) continue;

        uint32_t copy_size = size_raw;
        if (virt_size > 0 && virt_size < copy_size)
            copy_size = virt_size;
        memcpy(out_buf.data() + ptr_raw, image + virt_addr, copy_size);
    }

    // Write file
    HANDLE h = CreateFileW(output_path.c_str(), GENERIC_WRITE, 0, NULL,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;

    DWORD written = 0;
    bool ok = WriteFile(h, out_buf.data(), file_size, &written, NULL)
              && written == file_size;
    CloseHandle(h);
    if (!ok) DeleteFileW(output_path.c_str());
    return ok;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
DumpExtractResult extract_module_from_dump(
    const std::wstring& dump_path,
    const std::wstring& module_name,
    const std::wstring& output_path)
{
    FileReader reader;
    if (!reader.open(dump_path))
        return DumpExtractResult::FileError;

    uint64_t dump_size = reader.size();

    // 1. Parse minidump header
    if (dump_size < sizeof(MdmpHeader))
        return DumpExtractResult::NotMinidump;

    MdmpHeader hdr;
    if (!reader.read_at(0, &hdr, sizeof(hdr)))
        return DumpExtractResult::FileError;
    if (hdr.signature != MDMP_SIGNATURE)
        return DumpExtractResult::NotMinidump;

    // 2. Locate ModuleListStream and Memory64ListStream
    uint32_t mod_stream_rva  = 0;
    uint32_t mem64_stream_rva = 0;

    for (uint32_t i = 0; i < hdr.num_streams; ++i) {
        uint64_t dir_off = hdr.stream_dir_rva + static_cast<uint64_t>(i) * sizeof(MdmpDirectory);
        MdmpDirectory dir;
        if (!reader.read_at(dir_off, &dir, sizeof(dir)))
            return DumpExtractResult::FileError;
        if (dir.stream_type == STREAM_MODULE_LIST)
            mod_stream_rva = dir.rva;
        else if (dir.stream_type == STREAM_MEMORY64_LIST)
            mem64_stream_rva = dir.rva;
    }

    if (mod_stream_rva == 0 || mem64_stream_rva == 0)
        return DumpExtractResult::Malformed;

    // 3. Find module by name
    uint32_t num_modules = 0;
    if (!reader.read_at(mod_stream_rva, &num_modules, 4))
        return DumpExtractResult::FileError;

    const std::wstring target_base = wide_basename_lower(module_name);

    uint64_t module_base = 0;
    uint32_t module_size = 0;

    for (uint32_t i = 0; i < num_modules; ++i) {
        MdmpModule mod;
        uint64_t mod_off = mod_stream_rva + 4 + static_cast<uint64_t>(i) * sizeof(MdmpModule);
        if (!reader.read_at(mod_off, &mod, sizeof(mod)))
            return DumpExtractResult::FileError;

        if (mod.module_name_rva == 0) continue;

        uint32_t name_byte_len = 0;
        if (!reader.read_at(mod.module_name_rva, &name_byte_len, 4)) continue;
        if (name_byte_len == 0 || name_byte_len > 2048) continue;

        uint32_t char_count = name_byte_len / 2;
        std::vector<wchar_t> name_buf(char_count + 1, 0);
        if (!reader.read_at(mod.module_name_rva + 4, name_buf.data(), name_byte_len)) continue;

        std::wstring full_name(name_buf.data(), char_count);
        if (wide_basename_lower(full_name) == target_base) {
            module_base = mod.base_of_image;
            module_size = mod.size_of_image;
            break;
        }
    }

    if (module_base == 0 || module_size == 0)
        return DumpExtractResult::ModuleNotFound;

    // 4. Parse Memory64List header
    uint64_t num_ranges = 0;
    uint64_t base_rva   = 0;
    if (!reader.read_at(mem64_stream_rva,     &num_ranges, 8)) return DumpExtractResult::FileError;
    if (!reader.read_at(mem64_stream_rva + 8, &base_rva,   8)) return DumpExtractResult::FileError;

    // Cap to a sane limit
    const uint64_t MAX_RANGES = 1024 * 1024;
    if (num_ranges > MAX_RANGES)
        return DumpExtractResult::Malformed;

    uint64_t ranges_off  = mem64_stream_rva + 16;
    uint64_t module_end  = module_base + module_size;

    // 5. Build per-module range map (va -> dump file offset)
    struct DumpRange {
        uint64_t va_start;
        uint64_t va_end;
        uint64_t dump_offset; // file offset for va_start
    };
    std::vector<DumpRange> mod_ranges;

    {
        uint64_t cur_rva = base_rva;
        for (uint64_t r = 0; r < num_ranges; ++r) {
            MdmpMemoryDescriptor64 desc;
            if (!reader.read_at(ranges_off + r * sizeof(desc), &desc, sizeof(desc)))
                return DumpExtractResult::FileError;

            uint64_t range_end = desc.start + desc.size;
            if (desc.start < module_end && range_end > module_base) {
                uint64_t ov_start = (desc.start > module_base) ? desc.start : module_base;
                uint64_t ov_end   = (range_end < module_end)  ? range_end  : module_end;
                DumpRange dr;
                dr.va_start   = ov_start;
                dr.va_end     = ov_end;
                dr.dump_offset = cur_rva + (ov_start - desc.start);
                mod_ranges.push_back(dr);
            }
            cur_rva += desc.size;
        }
    }

    if (mod_ranges.empty())
        return DumpExtractResult::MemoryNotFound;

    // Helper: read `size` bytes at virtual address `va` into `buf` (zero-fill gaps)
    auto read_memory = [&](uint64_t va, void* buf, uint32_t size) -> bool {
        if (size == 0) return true;
        uint8_t* out = static_cast<uint8_t*>(buf);
        memset(out, 0, size);
        uint64_t va_end     = va + size;
        uint32_t bytes_read = 0;
        for (const DumpRange& dr : mod_ranges) {
            if (dr.va_start >= va_end) break;
            if (dr.va_end   <= va)     continue;
            uint64_t ov_start   = (dr.va_start > va)      ? dr.va_start : va;
            uint64_t ov_end     = (dr.va_end   < va_end)   ? dr.va_end   : va_end;
            uint32_t ov_size    = static_cast<uint32_t>(ov_end - ov_start);
            uint64_t dump_off   = dr.dump_offset + (ov_start - dr.va_start);
            uint32_t out_off    = static_cast<uint32_t>(ov_start - va);
            if (!reader.read_at(dump_off, out + out_off, ov_size)) return false;
            bytes_read += ov_size;
        }
        return bytes_read == size;
    };

    // 6. Read full module image from memory
    // Cap to a reasonable size (2 GB)
    if (module_size > 0x7FFF0000u)
        return DumpExtractResult::Malformed;

    std::vector<uint8_t> image(module_size, 0);
    // Read in 1 MB chunks; tolerate partial failures (unmapped pages → zeros)
    const uint32_t CHUNK = 1024 * 1024;
    for (uint32_t off = 0; off < module_size; off += CHUNK) {
        uint32_t sz = (CHUNK < module_size - off) ? CHUNK : module_size - off;
        read_memory(module_base + off, image.data() + off, sz);
        // Ignore per-chunk failures — zeros are acceptable for missing pages
    }

    // 7. Reconstruct and write the PE file
    if (!reconstruct_pe(image.data(), module_size, output_path))
        return DumpExtractResult::FileError;

    return DumpExtractResult::OK;
}

} // namespace pdbmatch
