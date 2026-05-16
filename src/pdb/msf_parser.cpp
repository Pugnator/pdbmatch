#include "pdb/msf_parser.h"
#include <cstring>

namespace pdbmatch {

static const char MSF_MAGIC[] = "Microsoft C/C++ MSF 7.00\r\n\x1a\x44\x53\0\0\0";
static const uint32_t MSF_MAGIC_SIZE = 32;
static const uint32_t SUPERBLOCK_SIZE = 56;

static bool is_power_of_two(uint32_t v) {
    return v != 0 && (v & (v - 1)) == 0;
}

MsfParseResult parse_msf_header(const FileReader& reader, MsfHeader& out) {
    uint64_t file_size = reader.size();

    if (file_size < SUPERBLOCK_SIZE) {
        return MsfParseResult::NotPDB;
    }

    // Read magic
    char magic[MSF_MAGIC_SIZE];
    if (!reader.read_at(0, magic, MSF_MAGIC_SIZE)) {
        return MsfParseResult::FileError;
    }
    if (std::memcmp(magic, MSF_MAGIC, MSF_MAGIC_SIZE) != 0) {
        return MsfParseResult::NotPDB;
    }

    // Read superblock fields after magic
    uint32_t fields[6]; // BlockSize, FreeBlockMap, NumBlocks, DirSize, Unknown, BlockMapAddr
    if (!reader.read_at(MSF_MAGIC_SIZE, fields, sizeof(fields))) {
        return MsfParseResult::FileError;
    }

    out.block_size      = fields[0];
    out.free_block_map  = fields[1];
    out.num_blocks      = fields[2];
    out.directory_size  = fields[3];
    // fields[4] is unknown/reserved
    out.block_map_addr  = fields[5];

    // Validate block_size: must be power of 2 between 512 and 32768
    if (!is_power_of_two(out.block_size) || out.block_size < 512 || out.block_size > 32768) {
        return MsfParseResult::Malformed;
    }

    // Validate num_blocks * block_size vs file size
    uint64_t expected_size = static_cast<uint64_t>(out.num_blocks) * out.block_size;
    if (expected_size > file_size) {
        return MsfParseResult::Malformed;
    }

    // Validate block_map_addr
    if (out.block_map_addr >= out.num_blocks) {
        return MsfParseResult::Malformed;
    }

    return MsfParseResult::OK;
}

MsfParseResult parse_stream_directory(const FileReader& reader, const MsfHeader& header,
                                      MsfStreamDirectory& out)
{
    uint64_t file_size = reader.size();

    // The block at block_map_addr contains the list of block numbers
    // that make up the stream directory itself.
    uint32_t dir_block_count = (header.directory_size + header.block_size - 1) / header.block_size;

    // Read the block map (array of block numbers for the directory)
    uint64_t block_map_offset = static_cast<uint64_t>(header.block_map_addr) * header.block_size;
    uint32_t block_map_bytes = dir_block_count * 4;

    if (block_map_offset + block_map_bytes > file_size) {
        return MsfParseResult::Malformed;
    }

    std::vector<uint32_t> dir_blocks(dir_block_count);
    if (!reader.read_at(block_map_offset, dir_blocks.data(), block_map_bytes)) {
        return MsfParseResult::FileError;
    }

    // Validate all directory block numbers
    for (uint32_t i = 0; i < dir_block_count; ++i) {
        if (dir_blocks[i] >= header.num_blocks) {
            return MsfParseResult::Malformed;
        }
    }

    // Read the full stream directory by concatenating its blocks
    std::vector<uint8_t> dir_data(static_cast<size_t>(dir_block_count) * header.block_size);
    for (uint32_t i = 0; i < dir_block_count; ++i) {
        uint64_t block_offset = static_cast<uint64_t>(dir_blocks[i]) * header.block_size;
        uint32_t read_size = header.block_size;

        // Last block might extend beyond directory_size but that's fine —
        // we only parse up to directory_size bytes
        if (block_offset + read_size > file_size) {
            return MsfParseResult::Malformed;
        }
        if (!reader.read_at(block_offset, dir_data.data() + static_cast<size_t>(i) * header.block_size, read_size)) {
            return MsfParseResult::FileError;
        }
    }

    // Parse stream directory from dir_data (up to directory_size bytes)
    if (header.directory_size < 4) {
        return MsfParseResult::Malformed;
    }

    uint32_t pos = 0;
    std::memcpy(&out.num_streams, dir_data.data() + pos, 4);
    pos += 4;

    // Sanity cap on stream count
    if (out.num_streams > 65536) {
        return MsfParseResult::Malformed;
    }

    // Read stream sizes
    uint32_t sizes_bytes = out.num_streams * 4;
    if (pos + sizes_bytes > header.directory_size) {
        return MsfParseResult::Malformed;
    }

    out.stream_sizes.resize(out.num_streams);
    std::memcpy(out.stream_sizes.data(), dir_data.data() + pos, sizes_bytes);
    pos += sizes_bytes;

    // Read block indices for each stream
    out.stream_blocks.resize(out.num_streams);
    for (uint32_t i = 0; i < out.num_streams; ++i) {
        uint32_t stream_size = out.stream_sizes[i];
        if (stream_size == 0xFFFFFFFF || stream_size == 0) {
            // Empty or deleted stream
            continue;
        }
        uint32_t block_count = (stream_size + header.block_size - 1) / header.block_size;
        uint32_t indices_bytes = block_count * 4;
        if (pos + indices_bytes > header.directory_size) {
            return MsfParseResult::Malformed;
        }
        out.stream_blocks[i].resize(block_count);
        std::memcpy(out.stream_blocks[i].data(), dir_data.data() + pos, indices_bytes);
        pos += indices_bytes;

        // Validate block indices
        for (uint32_t j = 0; j < block_count; ++j) {
            if (out.stream_blocks[i][j] >= header.num_blocks) {
                return MsfParseResult::Malformed;
            }
        }
    }

    return MsfParseResult::OK;
}

} // namespace pdbmatch
