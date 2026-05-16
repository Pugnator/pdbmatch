#ifndef PDBMATCH_COMMON_ERRORS_H
#define PDBMATCH_COMMON_ERRORS_H

namespace pdbmatch {

enum ExitCode {
    EXIT_SUCCESS_MATCH = 0,
    EXIT_MISMATCH      = 1,
    EXIT_INVALID_ARGS  = 2,
    EXIT_PARSE_ERROR   = 3,
    EXIT_UNSUPPORTED   = 4
};

} // namespace pdbmatch

#endif // PDBMATCH_COMMON_ERRORS_H
