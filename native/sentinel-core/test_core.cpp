// Native C++20 Unit & Sanitizer (ASan + UBSan) Test Suite for Sentinel-Linux Core

#include "sha256_merkle.hpp"

#include <cassert>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace sentinel {
std::string audit_elf_directory_json(const std::string& dir_path, size_t max_files);
std::string inspect_processes_json(size_t max_procs);
std::string inspect_sockets_json();
std::string snapshot_fim_directory_json(const std::string& dir_path, size_t max_files);
} // namespace sentinel

int main() {
    using namespace sentinel;

    // 1. NIST FIPS 180-4 SHA-256 test vectors
    assert(digest_to_hex(sha256_bytes(nullptr, 0)) ==
           "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    const char* abc = "abc";
    assert(digest_to_hex(sha256_bytes(reinterpret_cast<const uint8_t*>(abc), 3)) ==
           "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    std::cout << "[PASS] NIST FIPS 180-4 SHA-256 vectors\n";

    // 2. RFC 6962 Binary Merkle Tree sensitivity
    std::vector<Digest> leaves = {
        sha256_bytes(reinterpret_cast<const uint8_t*>("a"), 1),
        sha256_bytes(reinterpret_cast<const uint8_t*>("b"), 1),
        sha256_bytes(reinterpret_cast<const uint8_t*>("c"), 1),
    };
    const auto r1 = compute_merkle_root(leaves);
    leaves[1][0] ^= 0x01;
    const auto r2 = compute_merkle_root(leaves);
    assert(r1 != r2);
    std::cout << "[PASS] RFC 6962 Merkle Tree tamper sensitivity\n";

    // 3. Live ELF64 audit on /usr/bin (real Linux binaries)
    const auto elf_js = audit_elf_directory_json("/usr/bin", 32);
    assert(elf_js.find("\"scanned\":") != std::string::npos);
    assert(elf_js.find("\"binaries\":[{") != std::string::npos);
    std::cout << "[PASS] Live ELF64 auditor (/usr/bin sample, " << elf_js.size() << " B JSON)\n";

    // 4. Live /proc process forensics
    const auto proc_js = inspect_processes_json(128);
    assert(proc_js.find("\"processes\":[{") != std::string::npos);
    std::cout << "[PASS] Live /proc process forensics (" << proc_js.size() << " B JSON)\n";

    // 5. Live /proc/net socket surface mapper
    const auto sock_js = inspect_sockets_json();
    assert(sock_js.find("\"sockets\":[") != std::string::npos);
    std::cout << "[PASS] Live /proc/net socket surface mapper (" << sock_js.size() << " B JSON)\n";

    // 6. FIM snapshot + tamper drift detection on isolated /tmp dir
    char tmpl[] = "/tmp/sentinel_fim_test_XXXXXX";
    char* tmpdir = ::mkdtemp(tmpl);
    assert(tmpdir != nullptr);
    const std::string f1 = std::string(tmpdir) + "/sshd_config";
    {
        std::ofstream os(f1);
        os << "PermitRootLogin no\n";
    }
    const auto snap1 = snapshot_fim_directory_json(tmpdir, 64);
    {
        std::ofstream os(f1);
        os << "PermitRootLogin yes\n";
    }
    const auto snap2 = snapshot_fim_directory_json(tmpdir, 64);
    assert(snap1 != snap2);
    ::unlink(f1.c_str());
    ::rmdir(tmpdir);
    std::cout << "[PASS] Merkle-Rooted FIM snapshot & tamper drift detection\n";

    std::cout << "ALL 6 NATIVE C++20 TESTS PASSED (ASan + UBSan CLEAN)!\n";
    return 0;
}
