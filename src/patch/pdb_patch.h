#ifndef PDBMATCH_PATCH_PDB_PATCH_H
#define PDBMATCH_PATCH_PDB_PATCH_H

#include "common/guid_utils.h"
#include "pdb/pdb_info.h"
#include <string>

namespace pdbmatch {

enum class PatchResult {
    OK,
    BackupFailed,
    WriteFailed
};

// Create a backup of the PDB file at pdb_path + ".bak".
// Returns false if backup cannot be created.
bool create_backup(const std::wstring& pdb_path);

// Patch GUID and Age in the PDB at the offsets stored in pdb_info.
PatchResult patch_pdb_identity(const std::wstring& pdb_path,
                               const PdbInfo& pdb_info,
                               const DebugIdentity& new_identity);

} // namespace pdbmatch

#endif // PDBMATCH_PATCH_PDB_PATCH_H
