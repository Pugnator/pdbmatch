#ifndef PDBMATCH_COMMON_GUID_UTILS_H
#define PDBMATCH_COMMON_GUID_UTILS_H

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

namespace pdbmatch {

struct Guid {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t  data4[8];
};

inline bool operator==(const Guid& a, const Guid& b) {
    return std::memcmp(&a, &b, sizeof(Guid)) == 0;
}

inline bool operator!=(const Guid& a, const Guid& b) {
    return !(a == b);
}

struct DebugIdentity {
    Guid     guid;
    uint32_t age;
};

inline bool operator==(const DebugIdentity& a, const DebugIdentity& b) {
    return a.guid == b.guid && a.age == b.age;
}

inline bool operator!=(const DebugIdentity& a, const DebugIdentity& b) {
    return !(a == b);
}

inline std::string format_guid(const Guid& g) {
    char buf[64];
    snprintf(buf, sizeof(buf),
        "{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
        g.data1, g.data2, g.data3,
        g.data4[0], g.data4[1], g.data4[2], g.data4[3],
        g.data4[4], g.data4[5], g.data4[6], g.data4[7]);
    return std::string(buf);
}

} // namespace pdbmatch

#endif // PDBMATCH_COMMON_GUID_UTILS_H
