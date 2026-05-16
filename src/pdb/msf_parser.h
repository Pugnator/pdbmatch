#ifndef PDBMATCH_PDB_MSF_PARSER_H
#define PDBMATCH_PDB_MSF_PARSER_H

#include "common/file_reader.h"
#include <cstdint>
#include <vector>

namespace pdbmatch {

enum class MsfParseResult {
    OK,
    FileError,
    NotPDB,
    Malformed,
    UnsupportedFormat
};

struct MsfHeader {
    uint32_t block_size;
    uint32_t free_block_map;
    uint32_t num_blocks;
    uint32_t directory_size;
    uint32_t block_map_addr;
};

struct MsfStreamDirectory {
    uint32_t              num_streams;
    std::vector<uint32_t> stream_sizes;
    // Block indices for each stream
    std::vector<std::vector<uint32_t>> stream_blocks;
};

// Parse the MSF superblock and validate.
MsfParseResult parse_msf_header(const FileReader& reader, MsfHeader& out);

// Parse the stream directory given a valid MSF header.
MsfParseResult parse_stream_directory(const FileReader& reader, const MsfHeader& header,
                                      MsfStreamDirectory& out);

} // namespace pdbmatch

#endif // PDBMATCH_PDB_MSF_PARSER_H
