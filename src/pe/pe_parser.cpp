#include "pe/pe_parser.h"
#include <cstring>
#include <vector>

namespace pdbmatch {

// PE structures (minimal definitions for what we need)
#pragma pack(push, 1)

struct DosHeader {
    uint16_t e_magic;
    uint8_t  padding[58];
    uint32_t e_lfanew;
};

struct CoffHeader {
    uint16_t machine;
    uint16_t number_of_sections;
    uint32_t time_date_stamp;
    uint32_t pointer_to_symbol_table;
    uint32_t number_of_symbols;
    uint16_t size_of_optional_header;
    uint16_t characteristics;
};

struct DataDirectory {
    uint32_t virtual_address;
    uint32_t size;
};

struct SectionHeader {
    char     name[8];
    uint32_t virtual_size;
    uint32_t virtual_address;
    uint32_t size_of_raw_data;
    uint32_t pointer_to_raw_data;
    uint32_t pointer_to_relocations;
    uint32_t pointer_to_linenumbers;
    uint16_t number_of_relocations;
    uint16_t number_of_linenumbers;
    uint32_t characteristics;
};

struct DebugDirectoryEntry {
    uint32_t characteristics;
    uint32_t time_date_stamp;
    uint16_t major_version;
    uint16_t minor_version;
    uint32_t type;
    uint32_t size_of_data;
    uint32_t address_of_raw_data;
    uint32_t pointer_to_raw_data;
};

struct RsdsRecord {
    uint32_t signature;  // 'RSDS' = 0x53445352
    Guid     guid;
    uint32_t age;
    // followed by null-terminated PDB path
};

#pragma pack(pop)

static const uint16_t DOS_MAGIC = 0x5A4D;        // 'MZ'
static const uint32_t PE_SIGNATURE = 0x00004550;  // 'PE\0\0'
static const uint16_t PE32_MAGIC = 0x10B;
static const uint16_t PE32PLUS_MAGIC = 0x20B;
static const uint32_t CODEVIEW_DEBUG_TYPE = 2;
static const uint32_t RSDS_SIGNATURE = 0x53445352;
static const uint32_t NB10_SIGNATURE = 0x3031424E;
static const uint32_t DEBUG_DIRECTORY_INDEX = 6;

// Convert RVA to file offset using section table
static bool rva_to_offset(uint32_t rva, const std::vector<SectionHeader>& sections,
                          uint64_t file_size, uint64_t& out_offset)
{
    for (size_t i = 0; i < sections.size(); ++i) {
        const SectionHeader& s = sections[i];
        if (rva >= s.virtual_address && rva < s.virtual_address + s.virtual_size) {
            uint32_t delta = rva - s.virtual_address;
            uint64_t offset = static_cast<uint64_t>(s.pointer_to_raw_data) + delta;
            if (offset >= file_size) {
                return false;
            }
            out_offset = offset;
            return true;
        }
    }
    return false;
}

PeParseResult parse_pe_debug_info(const FileReader& reader, PeDebugInfo& out) {
    uint64_t file_size = reader.size();

    // Read DOS header
    if (file_size < sizeof(DosHeader)) {
        return PeParseResult::NotPE;
    }

    DosHeader dos;
    if (!reader.read_at(0, &dos, sizeof(dos))) {
        return PeParseResult::FileError;
    }
    if (dos.e_magic != DOS_MAGIC) {
        return PeParseResult::NotPE;
    }

    // Validate e_lfanew
    uint64_t pe_offset = dos.e_lfanew;
    if (pe_offset + 4 > file_size) {
        return PeParseResult::Malformed;
    }

    // Read PE signature
    uint32_t pe_sig;
    if (!reader.read_at(pe_offset, &pe_sig, 4)) {
        return PeParseResult::FileError;
    }
    if (pe_sig != PE_SIGNATURE) {
        return PeParseResult::NotPE;
    }

    // Read COFF header
    uint64_t coff_offset = pe_offset + 4;
    if (coff_offset + sizeof(CoffHeader) > file_size) {
        return PeParseResult::Malformed;
    }

    CoffHeader coff;
    if (!reader.read_at(coff_offset, &coff, sizeof(coff))) {
        return PeParseResult::FileError;
    }

    out.coff_timestamp = coff.time_date_stamp;

    // Read Optional header magic to determine PE32 vs PE32+
    uint64_t opt_offset = coff_offset + sizeof(CoffHeader);
    if (opt_offset + 2 > file_size) {
        return PeParseResult::Malformed;
    }

    uint16_t opt_magic;
    if (!reader.read_at(opt_offset, &opt_magic, 2)) {
        return PeParseResult::FileError;
    }

    // Determine offset to data directories
    uint32_t num_data_dirs;
    uint64_t data_dir_offset;

    if (opt_magic == PE32_MAGIC) {
        // PE32: NumberOfRvaAndSizes at offset 92 from start of optional header
        uint64_t nrva_offset = opt_offset + 92;
        if (nrva_offset + 4 > file_size) {
            return PeParseResult::Malformed;
        }
        if (!reader.read_at(nrva_offset, &num_data_dirs, 4)) {
            return PeParseResult::FileError;
        }
        data_dir_offset = nrva_offset + 4;
    } else if (opt_magic == PE32PLUS_MAGIC) {
        // PE32+: NumberOfRvaAndSizes at offset 108 from start of optional header
        uint64_t nrva_offset = opt_offset + 108;
        if (nrva_offset + 4 > file_size) {
            return PeParseResult::Malformed;
        }
        if (!reader.read_at(nrva_offset, &num_data_dirs, 4)) {
            return PeParseResult::FileError;
        }
        data_dir_offset = nrva_offset + 4;
    } else {
        return PeParseResult::Malformed;
    }

    // Check that debug directory index is available
    if (num_data_dirs <= DEBUG_DIRECTORY_INDEX) {
        return PeParseResult::NoDebugDirectory;
    }

    // Read debug data directory entry
    uint64_t debug_dd_offset = data_dir_offset + DEBUG_DIRECTORY_INDEX * sizeof(DataDirectory);
    if (debug_dd_offset + sizeof(DataDirectory) > file_size) {
        return PeParseResult::Malformed;
    }

    DataDirectory debug_dd;
    if (!reader.read_at(debug_dd_offset, &debug_dd, sizeof(debug_dd))) {
        return PeParseResult::FileError;
    }

    if (debug_dd.virtual_address == 0 || debug_dd.size == 0) {
        return PeParseResult::NoDebugDirectory;
    }

    // Read section table for RVA conversion
    uint64_t section_table_offset = opt_offset + coff.size_of_optional_header;
    if (section_table_offset + static_cast<uint64_t>(coff.number_of_sections) * sizeof(SectionHeader) > file_size) {
        return PeParseResult::Malformed;
    }

    std::vector<SectionHeader> sections(coff.number_of_sections);
    if (coff.number_of_sections > 0) {
        if (!reader.read_at(section_table_offset, sections.data(),
                            coff.number_of_sections * sizeof(SectionHeader))) {
            return PeParseResult::FileError;
        }
    }

    // Convert debug directory RVA to file offset
    uint64_t debug_dir_file_offset;
    if (!rva_to_offset(debug_dd.virtual_address, sections, file_size, debug_dir_file_offset)) {
        return PeParseResult::Malformed;
    }

    // Iterate debug directory entries
    uint32_t num_entries = debug_dd.size / sizeof(DebugDirectoryEntry);
    if (num_entries == 0) {
        return PeParseResult::NoDebugDirectory;
    }

    // Cap to reasonable limit
    if (num_entries > 64) {
        num_entries = 64;
    }

    // First pass: collect all debug directory entries
    for (uint32_t i = 0; i < num_entries; ++i) {
        uint64_t entry_offset = debug_dir_file_offset + i * sizeof(DebugDirectoryEntry);
        if (entry_offset + sizeof(DebugDirectoryEntry) > file_size) {
            return PeParseResult::Malformed;
        }

        DebugDirectoryEntry entry;
        if (!reader.read_at(entry_offset, &entry, sizeof(entry))) {
            return PeParseResult::FileError;
        }

        DebugDirEntry dde;
        dde.characteristics = entry.characteristics;
        dde.time_date_stamp = entry.time_date_stamp;
        dde.major_version = entry.major_version;
        dde.minor_version = entry.minor_version;
        dde.type = entry.type;
        dde.size_of_data = entry.size_of_data;
        dde.rva = entry.address_of_raw_data;
        dde.file_offset = entry.pointer_to_raw_data;
        out.debug_entries.push_back(dde);
    }

    // Second pass: find and parse CodeView RSDS entry
    for (uint32_t i = 0; i < num_entries; ++i) {
        const DebugDirEntry& dde = out.debug_entries[i];
        if (dde.type != CODEVIEW_DEBUG_TYPE) {
            continue;
        }

        // Found CodeView entry — read the signature
        uint64_t cv_offset = dde.file_offset;
        if (cv_offset + 4 > file_size) {
            return PeParseResult::Malformed;
        }

        uint32_t cv_sig;
        if (!reader.read_at(cv_offset, &cv_sig, 4)) {
            return PeParseResult::FileError;
        }

        // Check for NB10 (unsupported legacy format)
        if (cv_sig == NB10_SIGNATURE) {
            return PeParseResult::UnsupportedFormat;
        }

        // Must be RSDS
        if (cv_sig != RSDS_SIGNATURE) {
            continue;
        }

        // Read RSDS record
        if (cv_offset + sizeof(RsdsRecord) > file_size) {
            return PeParseResult::Malformed;
        }

        RsdsRecord rsds;
        if (!reader.read_at(cv_offset, &rsds, sizeof(rsds))) {
            return PeParseResult::FileError;
        }

        out.identity.guid = rsds.guid;
        out.identity.age = rsds.age;

        // Read PDB path (bounded read)
        uint64_t path_offset = cv_offset + sizeof(RsdsRecord);
        uint32_t max_path_len = 260;
        if (path_offset + max_path_len > file_size) {
            max_path_len = static_cast<uint32_t>(file_size - path_offset);
        }

        if (max_path_len > 0) {
            std::vector<char> path_buf(max_path_len, 0);
            if (reader.read_at(path_offset, path_buf.data(), max_path_len)) {
                // Ensure null termination
                path_buf[max_path_len - 1] = '\0';
                out.pdb_path = path_buf.data();
            }
        }

        return PeParseResult::OK;
    }

    return PeParseResult::NoDebugDirectory;
}

} // namespace pdbmatch
