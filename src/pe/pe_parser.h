#ifndef PDBMATCH_PE_PE_PARSER_H
#define PDBMATCH_PE_PE_PARSER_H

#include "common/guid_utils.h"
#include "common/file_reader.h"
#include <string>
#include <vector>

namespace pdbmatch {

enum class PeParseResult {
    OK,
    FileError,
    NotPE,
    NoDebugDirectory,
    UnsupportedFormat,  // NB10 or non-RSDS
    Malformed
};

struct DebugDirEntry {
    uint32_t characteristics;
    uint32_t time_date_stamp;
    uint16_t major_version;
    uint16_t minor_version;
    uint32_t type;
    uint32_t size_of_data;
    uint32_t rva;
    uint32_t file_offset;
};

struct PeDebugInfo {
    DebugIdentity identity;
    std::string   pdb_path;
    uint32_t      coff_timestamp;
    std::vector<DebugDirEntry> debug_entries;
};

// Extract the RSDS debug identity from a PE file.
PeParseResult parse_pe_debug_info(const FileReader& reader, PeDebugInfo& out);

} // namespace pdbmatch

#endif // PDBMATCH_PE_PE_PARSER_H
