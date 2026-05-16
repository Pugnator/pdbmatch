#include "common/errors.h"
#include "common/file_reader.h"
#include "common/guid_utils.h"
#include "dump/minidump_reader.h"
#include "pe/pe_parser.h"
#include "pdb/msf_parser.h"
#include "pdb/pdb_info.h"
#include "patch/pdb_patch.h"

#include <cstdio>
#include <cstring>
#include <string>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

using namespace pdbmatch;

static const char* VERSION_STRING = "pdbmatch 1.0";

static const char* debug_type_name(uint32_t type) {
    switch (type) {
        case 0:  return "Unknown";
        case 1:  return "COFF";
        case 2:  return "CodeView";
        case 3:  return "FPO";
        case 4:  return "Misc";
        case 5:  return "Exception";
        case 6:  return "Fixup";
        case 7:  return "OmapToSrc";
        case 8:  return "OmapFromSrc";
        case 9:  return "Borland";
        case 10: return "Reserved10";
        case 11: return "CLSID";
        case 13: return "ILTCG";
        case 14: return "MPX";
        case 16: return "Repro";
        default: return "Unknown";
    }
}

static std::string basename_from_path(const char* path) {
    const char* last_sep = path;
    for (const char* p = path; *p; ++p) {
        if (*p == '\\' || *p == '/') last_sep = p + 1;
    }
    if (last_sep > path) return std::string(last_sep);
    return std::string(path);
}

static void print_usage() {
    fprintf(stdout,
        "Usage: pdbmatch <command> [args]\n"
        "\n"
        "Commands:\n"
        "  --check  <executable> <pdb>                  Validate PDB matches executable\n"
        "  --patch  <executable> <pdb>                  Patch PDB identity to match executable\n"
        "  --extract <dump> <module_name> <output_exe>  Extract PE module from full dump\n"
        "  --help                                       Show this help message\n"
        "  --version                                    Show version information\n"
        "\n"
        "Exit codes:\n"
        "  0  Success / Match\n"
        "  1  Mismatch (--check only)\n"
        "  2  Invalid arguments\n"
        "  3  Parse or I/O error\n"
        "  4  Unsupported format\n"
    );
}

static void print_error(const char* msg) {
    fprintf(stderr, "error: %s\n", msg);
}

static std::wstring to_wide(const char* s) {
    int len = MultiByteToWideChar(CP_ACP, 0, s, -1, NULL, 0);
    if (len <= 0) return std::wstring();
    std::wstring result(len - 1, L'\0');
    MultiByteToWideChar(CP_ACP, 0, s, -1, &result[0], len);
    return result;
}

// Parse PDB file: MSF header + stream directory + info stream
static int parse_pdb(const std::wstring& path, PdbInfo& info) {
    FileReader reader;
    if (!reader.open(path)) {
        print_error("cannot open PDB file");
        return EXIT_PARSE_ERROR;
    }

    MsfHeader msf_header;
    MsfParseResult msf_result = parse_msf_header(reader, msf_header);
    if (msf_result == MsfParseResult::NotPDB) {
        print_error("not a valid PDB file");
        return EXIT_PARSE_ERROR;
    }
    if (msf_result != MsfParseResult::OK) {
        print_error("malformed PDB file");
        return EXIT_PARSE_ERROR;
    }

    MsfStreamDirectory dir;
    MsfParseResult dir_result = parse_stream_directory(reader, msf_header, dir);
    if (dir_result != MsfParseResult::OK) {
        print_error("malformed PDB stream directory");
        return EXIT_PARSE_ERROR;
    }

    PdbInfoResult info_result = parse_pdb_info(reader, msf_header, dir, info);
    if (info_result == PdbInfoResult::UnsupportedVersion) {
        print_error("unsupported PDB format");
        return EXIT_UNSUPPORTED;
    }
    if (info_result != PdbInfoResult::OK) {
        print_error("malformed PDB info stream");
        return EXIT_PARSE_ERROR;
    }

    return -1; // success sentinel
}

// Parse PE file: extract debug identity
static int parse_pe(const std::wstring& path, PeDebugInfo& info) {
    FileReader reader;
    if (!reader.open(path)) {
        print_error("cannot open executable file");
        return EXIT_PARSE_ERROR;
    }

    PeParseResult result = parse_pe_debug_info(reader, info);
    switch (result) {
        case PeParseResult::OK:
            return -1; // success sentinel
        case PeParseResult::NotPE:
            print_error("not a valid PE file");
            return EXIT_PARSE_ERROR;
        case PeParseResult::NoDebugDirectory:
            print_error("no debug directory found");
            return EXIT_PARSE_ERROR;
        case PeParseResult::UnsupportedFormat:
            print_error("unsupported debug format: NB10");
            return EXIT_UNSUPPORTED;
        case PeParseResult::Malformed:
            print_error("malformed PE file");
            return EXIT_PARSE_ERROR;
        default:
            print_error("failed to read executable");
            return EXIT_PARSE_ERROR;
    }
}

int main(int argc, char* argv[]) {
    // Parse command
    if (argc < 2) {
        print_error("no command specified");
        print_usage();
        return EXIT_INVALID_ARGS;
    }

    const char* command = argv[1];

    if (strcmp(command, "--help") == 0 || strcmp(command, "-h") == 0) {
        print_usage();
        return EXIT_SUCCESS_MATCH;
    }

    if (strcmp(command, "--version") == 0 || strcmp(command, "-v") == 0) {
        fprintf(stdout, "%s\n", VERSION_STRING);
        return EXIT_SUCCESS_MATCH;
    }

    bool do_check   = (strcmp(command, "--check")   == 0);
    bool do_patch   = (strcmp(command, "--patch")   == 0);
    bool do_extract = (strcmp(command, "--extract") == 0);

    if (!do_check && !do_patch && !do_extract) {
        print_error("unknown command");
        print_usage();
        return EXIT_INVALID_ARGS;
    }

    // --extract <dump> <module_name> <output_exe>
    if (do_extract) {
        if (argc < 5) {
            print_error("--extract requires: <dump> <module_name> <output_exe>");
            print_usage();
            return EXIT_INVALID_ARGS;
        }
        std::wstring dump_path   = to_wide(argv[2]);
        std::wstring module_name = to_wide(argv[3]);
        std::wstring output_path = to_wide(argv[4]);

        DumpExtractResult result = extract_module_from_dump(dump_path, module_name, output_path);
        switch (result) {
            case DumpExtractResult::OK:
                fprintf(stdout, "EXTRACTED\n");
                return EXIT_SUCCESS_MATCH;
            case DumpExtractResult::NotMinidump:
                print_error("not a valid minidump file");
                return EXIT_PARSE_ERROR;
            case DumpExtractResult::ModuleNotFound:
                print_error("module not found in dump");
                return EXIT_PARSE_ERROR;
            case DumpExtractResult::MemoryNotFound:
                print_error("module memory not found in dump");
                return EXIT_PARSE_ERROR;
            case DumpExtractResult::Malformed:
                print_error("malformed dump file");
                return EXIT_PARSE_ERROR;
            default:
                print_error("failed to extract module");
                return EXIT_PARSE_ERROR;
        }
    }

    if (argc < 4) {
        print_error("expected two file arguments");
        print_usage();
        return EXIT_INVALID_ARGS;
    }

    // Detect file types by content
    std::wstring arg1 = to_wide(argv[2]);
    std::wstring arg2 = to_wide(argv[3]);

    FileType type1 = FileReader::detect_type(arg1);
    FileType type2 = FileReader::detect_type(arg2);

    // Handle detection failures
    if (type1 == FileType::Unknown) {
        print_error("cannot identify file type of first argument");
        return EXIT_PARSE_ERROR;
    }
    if (type2 == FileType::Unknown) {
        print_error("cannot identify file type of second argument");
        return EXIT_PARSE_ERROR;
    }

    // Both same type
    if (type1 == type2) {
        if (type1 == FileType::PE) {
            print_error("both files appear to be PE executables");
        } else {
            print_error("both files appear to be PDB files");
        }
        return EXIT_INVALID_ARGS;
    }

    // Assign roles
    std::wstring pe_path, pdb_path;
    if (type1 == FileType::PE && type2 == FileType::PDB) {
        pe_path = arg1;
        pdb_path = arg2;
    } else {
        pe_path = arg2;
        pdb_path = arg1;
    }

    // Parse PE
    PeDebugInfo pe_info;
    int pe_err = parse_pe(pe_path, pe_info);
    if (pe_err >= 0) return pe_err;

    // Parse PDB
    PdbInfo pdb_info;
    int pdb_err = parse_pdb(pdb_path, pdb_info);
    if (pdb_err >= 0) return pdb_err;

    // Compare identities
    bool match = (pe_info.identity == pdb_info.identity);

    if (do_check) {
        // Verbose output
        std::string pe_name = basename_from_path(argv[2]);
        std::string pdb_name = basename_from_path(argv[3]);
        // Determine which arg was which based on detection
        if (type1 == FileType::PDB) {
            std::swap(pe_name, pdb_name);
        }

        fprintf(stdout, "%s\n\n\n", VERSION_STRING);
        fprintf(stdout, "Executable: %s\n", pe_name.c_str());
        fprintf(stdout, "Debug info file: %s\n", pdb_name.c_str());
        fprintf(stdout, "\nExecutable:\n");
        fprintf(stdout, "TimeDateStamp: %08x\n", pe_info.coff_timestamp);

        for (size_t i = 0; i < pe_info.debug_entries.size(); ++i) {
            const DebugDirEntry& e = pe_info.debug_entries[i];
            fprintf(stdout, "Debug info: %u ( %s )\n", e.type, debug_type_name(e.type));
            fprintf(stdout, "TimeStamp: %08x  Characteristics: %u  MajorVer: %u  MinorVer: %u\n",
                    e.time_date_stamp, e.characteristics, e.major_version, e.minor_version);
            fprintf(stdout, "Size: %u  RVA: %08x  FileOffset: %08x\n",
                    e.size_of_data, e.rva, e.file_offset);
            if (e.type == 2) {
                fprintf(stdout, "CodeView format: RSDS\n");
                fprintf(stdout, "Signature: %s  Age: %u\n",
                        format_guid(pe_info.identity.guid).c_str(), pe_info.identity.age);
                fprintf(stdout, "PdbFile: %s\n", pe_info.pdb_path.c_str());
            }
        }

        fprintf(stdout, "\nDebug information file:\n");
        fprintf(stdout, "Format: PDB 7.00\n");
        fprintf(stdout, "Signature: %s  Age: %u\n",
                format_guid(pdb_info.identity.guid).c_str(), pdb_info.identity.age);
        if (pdb_info.dbi_age != 0 && pdb_info.dbi_age != pdb_info.identity.age) {
            fprintf(stdout, "DBI Age: %u (inconsistent)\n", pdb_info.dbi_age);
        }

        fprintf(stdout, "\nResult: %s\n", match ? "Matched" : "Mismatched");

        return match ? EXIT_SUCCESS_MATCH : EXIT_MISMATCH;
    }

    // --patch mode
    if (match) {
        fprintf(stdout, "MATCH\n");
        return EXIT_SUCCESS_MATCH;
    }

    // Patch PDB identity
    PatchResult patch_result = patch_pdb_identity(pdb_path, pdb_info, pe_info.identity);
    switch (patch_result) {
        case PatchResult::OK:
            fprintf(stdout, "PATCHED\n");
            return EXIT_SUCCESS_MATCH;
        case PatchResult::BackupFailed:
            print_error("backup failed: cannot create .bak file");
            return EXIT_PARSE_ERROR;
        case PatchResult::WriteFailed:
            print_error("failed to write patched PDB");
            return EXIT_PARSE_ERROR;
    }

    return EXIT_PARSE_ERROR;
}
