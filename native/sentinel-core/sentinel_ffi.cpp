// C ABI FFI Boundary for `libsentinel_core.so` (callable cleanly from Python ctypes)

#include "sha256_merkle.hpp"

#include <cstdlib>
#include <cstring>
#include <string>

namespace sentinel {
std::string audit_elf_directory_json(const std::string& dir_path, size_t max_files);
std::string inspect_processes_json(size_t max_procs);
std::string inspect_sockets_json();
std::string snapshot_fim_directory_json(const std::string& dir_path, size_t max_files);
} // namespace sentinel

static char* dup_str(const std::string& s) {
    char* p = static_cast<char*>(std::malloc(s.size() + 1));
    if (!p) return nullptr;
    std::memcpy(p, s.data(), s.size());
    p[s.size()] = '\0';
    return p;
}

extern "C" {

void sentinel_free_str(char* ptr) noexcept {
    std::free(ptr);
}

char* sentinel_audit_elf_dir(const char* dir_path, size_t max_files) noexcept {
    if (!dir_path) return nullptr;
    try {
        return dup_str(sentinel::audit_elf_directory_json(dir_path, max_files));
    } catch (...) {
        return nullptr;
    }
}

char* sentinel_inspect_processes(size_t max_procs) noexcept {
    try {
        return dup_str(sentinel::inspect_processes_json(max_procs));
    } catch (...) {
        return nullptr;
    }
}

char* sentinel_inspect_sockets() noexcept {
    try {
        return dup_str(sentinel::inspect_sockets_json());
    } catch (...) {
        return nullptr;
    }
}

char* sentinel_snapshot_fim(const char* dir_path, size_t max_files) noexcept {
    if (!dir_path) return nullptr;
    try {
        return dup_str(sentinel::snapshot_fim_directory_json(dir_path, max_files));
    } catch (...) {
        return nullptr;
    }
}

char* sentinel_sha256_self_test() noexcept {
    try {
        const auto d_empty = sentinel::digest_to_hex(sentinel::sha256_bytes(nullptr, 0));
        const char* abc = "abc";
        const auto d_abc = sentinel::digest_to_hex(
            sentinel::sha256_bytes(reinterpret_cast<const uint8_t*>(abc), 3));
        const bool ok = (d_empty == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") &&
                        (d_abc == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        std::string js = std::string("{\"passed\":") + (ok ? "true" : "false") +
                         ",\"sha256_empty\":\"" + d_empty +
                         "\",\"sha256_abc\":\"" + d_abc + "\"}";
        return dup_str(js);
    } catch (...) {
        return nullptr;
    }
}

} // extern "C"
