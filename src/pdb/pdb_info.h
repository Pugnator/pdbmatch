#ifndef PDBMATCH_PDB_PDB_INFO_H
#define PDBMATCH_PDB_PDB_INFO_H

#include "common/guid_utils.h"
#include "common/file_reader.h"
#include "pdb/msf_parser.h"

namespace pdbmatch {

enum class PdbInfoResult {
    OK,
    FileError,
    Malformed,
    UnsupportedVersion
};

struct PdbInfo {
    DebugIdentity identity;
    uint32_t      version;
    uint32_t      timestamp;
    uint32_t      dbi_age;
    // File byte offset of the Age field in PDB info stream (for patching)
    uint64_t      age_file_offset;
    // File byte offset of the GUID field in PDB info stream (for patching)
    uint64_t      guid_file_offset;
    // File byte offset of the Age field in DBI stream (for patching)
    uint64_t      dbi_age_file_offset;
};

// Read PDB info stream (Stream 1) and extract identity + file offsets.
PdbInfoResult parse_pdb_info(const FileReader& reader, const MsfHeader& header,
                             const MsfStreamDirectory& dir, PdbInfo& out);

} // namespace pdbmatch

#endif // PDBMATCH_PDB_PDB_INFO_H
