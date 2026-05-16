cmake_minimum_required(VERSION 3.15)
project(pdbmatch VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(pdbmatch
    src/main.cpp
    src/common/file_reader.cpp
    src/common/guid_utils.cpp
    src/dump/minidump_reader.cpp
    src/pe/pe_parser.cpp
    src/pdb/msf_parser.cpp
    src/pdb/pdb_info.cpp
    src/patch/pdb_patch.cpp
)

target_include_directories(pdbmatch PRIVATE src)

# Always generate PDB for symbol matching
if(MSVC)
    target_compile_options(pdbmatch PRIVATE /Zi)
    target_link_options(pdbmatch PRIVATE /DEBUG /OPT:REF /OPT:ICF)
endif()
