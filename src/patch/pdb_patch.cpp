#include "patch/pdb_patch.h"
#include "common/file_reader.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace pdbmatch {

bool create_backup(const std::wstring& pdb_path) {
    std::wstring backup_path = pdb_path + L".bak";
    // FALSE = overwrite existing backup
    return CopyFileW(pdb_path.c_str(), backup_path.c_str(), FALSE) != 0;
}

PatchResult patch_pdb_identity(const std::wstring& pdb_path,
                               const PdbInfo& pdb_info,
                               const DebugIdentity& new_identity)
{
    // Create backup first — abort entirely if this fails
    if (!create_backup(pdb_path)) {
        return PatchResult::BackupFailed;
    }

    // Open PDB for writing
    FileReader writer;
    if (!writer.open(pdb_path, true)) {
        return PatchResult::WriteFailed;
    }

    // Write Age (4 bytes) to PDB info stream
    if (!writer.write_at(pdb_info.age_file_offset, &new_identity.age, 4)) {
        return PatchResult::WriteFailed;
    }

    // Write GUID (16 bytes) to PDB info stream
    if (!writer.write_at(pdb_info.guid_file_offset, &new_identity.guid, sizeof(Guid))) {
        return PatchResult::WriteFailed;
    }

    // Write Age to DBI stream (Stream 3) if offset is known
    if (pdb_info.dbi_age_file_offset != 0) {
        if (!writer.write_at(pdb_info.dbi_age_file_offset, &new_identity.age, 4)) {
            return PatchResult::WriteFailed;
        }
    }

    return PatchResult::OK;
}

} // namespace pdbmatch
