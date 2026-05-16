#include "pdb/pdb_info.h"
#include <cstring>

namespace pdbmatch {

static const uint32_t PDB_VERSION_VC70 = 20000404;
static const uint32_t PDB_INFO_STREAM_INDEX = 1;
static const uint32_t PDB_INFO_MIN_SIZE = 28; // version(4) + timestamp(4) + age(4) + guid(16)
static const uint32_t DBI_STREAM_INDEX = 3;
static const uint32_t DBI_HEADER_MIN_SIZE = 12; // version_sig(4) + version(4) + age(4)

PdbInfoResult parse_pdb_info(const FileReader& reader, const MsfHeader& header,
                             const MsfStreamDirectory& dir, PdbInfo& out)
{
    // Ensure Stream 1 exists
    if (dir.num_streams <= PDB_INFO_STREAM_INDEX) {
        return PdbInfoResult::Malformed;
    }

    uint32_t stream_size = dir.stream_sizes[PDB_INFO_STREAM_INDEX];
    if (stream_size < PDB_INFO_MIN_SIZE) {
        return PdbInfoResult::Malformed;
    }

    const std::vector<uint32_t>& blocks = dir.stream_blocks[PDB_INFO_STREAM_INDEX];
    if (blocks.empty()) {
        return PdbInfoResult::Malformed;
    }

    // We only need the first 28 bytes of Stream 1.
    // These will be in the first block of the stream.
    uint64_t first_block_offset = static_cast<uint64_t>(blocks[0]) * header.block_size;

    // Validate offset
    if (first_block_offset + PDB_INFO_MIN_SIZE > reader.size()) {
        return PdbInfoResult::Malformed;
    }

    uint8_t buf[PDB_INFO_MIN_SIZE];
    if (!reader.read_at(first_block_offset, buf, PDB_INFO_MIN_SIZE)) {
        return PdbInfoResult::FileError;
    }

    // Parse: version(4), timestamp(4), age(4), guid(16)
    uint32_t version;
    std::memcpy(&version, buf, 4);

    if (version != PDB_VERSION_VC70) {
        return PdbInfoResult::UnsupportedVersion;
    }

    uint32_t timestamp;
    std::memcpy(&timestamp, buf + 4, 4);

    uint32_t age;
    std::memcpy(&age, buf + 8, 4);

    Guid guid;
    std::memcpy(&guid, buf + 12, 16);

    out.version = version;
    out.timestamp = timestamp;
    out.identity.age = age;
    out.identity.guid = guid;

    // Record file offsets for patching
    out.age_file_offset = first_block_offset + 8;
    out.guid_file_offset = first_block_offset + 12;

    // Read DBI stream (Stream 3) Age
    out.dbi_age = 0;
    out.dbi_age_file_offset = 0;
    if (dir.num_streams > DBI_STREAM_INDEX) {
        uint32_t dbi_stream_size = dir.stream_sizes[DBI_STREAM_INDEX];
        if (dbi_stream_size >= DBI_HEADER_MIN_SIZE) {
            const std::vector<uint32_t>& dbi_blocks = dir.stream_blocks[DBI_STREAM_INDEX];
            if (!dbi_blocks.empty()) {
                uint64_t dbi_block_offset = static_cast<uint64_t>(dbi_blocks[0]) * header.block_size;
                if (dbi_block_offset + DBI_HEADER_MIN_SIZE <= reader.size()) {
                    uint8_t dbi_buf[DBI_HEADER_MIN_SIZE];
                    if (reader.read_at(dbi_block_offset, dbi_buf, DBI_HEADER_MIN_SIZE)) {
                        int32_t dbi_version_sig;
                        std::memcpy(&dbi_version_sig, dbi_buf, 4);
                        if (dbi_version_sig == -1) {
                            std::memcpy(&out.dbi_age, dbi_buf + 8, 4);
                            out.dbi_age_file_offset = dbi_block_offset + 8;
                        }
                    }
                }
            }
        }
    }

    return PdbInfoResult::OK;
}

} // namespace pdbmatch
