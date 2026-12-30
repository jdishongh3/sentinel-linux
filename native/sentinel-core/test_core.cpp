// Native C++20 Unit & Sanitizer (ASan + UBSan) Test Suite for Sentinel-Linux Core

#include "sha256_merkle.hpp"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <elf.h>
#include <fstream>
#include <iostream>
#include <limits>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace sentinel {
std::string audit_elf_directory_json(const std::string& dir_path, size_t max_files);
std::string inspect_processes_json(size_t max_procs);
std::string inspect_sockets_json();
std::string snapshot_fim_directory_json(const std::string& dir_path, size_t max_files);
} // namespace sentinel

static void write_bytes_file(const std::string& path, const std::vector<uint8_t>& data) {
    std::ofstream os(path, std::ios::binary);
    assert(os.is_open());
    os.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    assert(os.good());
}

static std::vector<uint8_t> build_synthetic_elf(
    const std::string& dynstr_bytes,
    bool nul_terminate_dynstr,
    const std::string& rpath_str,
    bool wx_only_load,
    bool big_endian,
    bool overflow_phoff,
    bool dup_exec_stack = false) {

    std::vector<uint8_t> img;
    const size_t ehdr_sz = sizeof(Elf64_Ehdr);
    const size_t phdr_off = ehdr_sz;
    const size_t phdr_cnt = dup_exec_stack ? 4 : 3; // PT_LOAD, PT_DYNAMIC, PT_GNU_STACK[, PT_GNU_STACK]
    const size_t dyn_off = phdr_off + phdr_cnt * sizeof(Elf64_Phdr);
    const size_t dyn_cnt = rpath_str.empty() ? 3 : 4; // DT_STRTAB, DT_STRSZ, [DT_RUNPATH], DT_NULL
    const size_t str_off = dyn_off + dyn_cnt * sizeof(Elf64_Dyn);

    std::string strtab = dynstr_bytes;
    size_t rpath_off = 0;
    if (!rpath_str.empty()) {
        if (strtab.empty() || strtab.back() != '\0') strtab.push_back('\0');
        rpath_off = strtab.size();
        strtab += rpath_str;
    }
    if (nul_terminate_dynstr) strtab.push_back('\0');

    img.assign(str_off + strtab.size(), 0u);

    Elf64_Ehdr eh{};
    eh.e_ident[EI_MAG0] = ELFMAG0;
    eh.e_ident[EI_MAG1] = ELFMAG1;
    eh.e_ident[EI_MAG2] = ELFMAG2;
    eh.e_ident[EI_MAG3] = ELFMAG3;
    eh.e_ident[EI_CLASS] = ELFCLASS64;
    eh.e_ident[EI_DATA] = big_endian ? ELFDATA2MSB : ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_type = ET_DYN;
    eh.e_machine = EM_X86_64;
    eh.e_version = EV_CURRENT;
    eh.e_phoff = overflow_phoff ? (std::numeric_limits<uint64_t>::max() - sizeof(Elf64_Phdr) + 1u) : phdr_off;
    eh.e_ehsize = sizeof(Elf64_Ehdr);
    eh.e_phentsize = sizeof(Elf64_Phdr);
    eh.e_phnum = overflow_phoff ? 1u : static_cast<uint16_t>(phdr_cnt);
    std::memcpy(img.data(), &eh, sizeof(eh));

    std::vector<Elf64_Phdr> ph(phdr_cnt);
    ph[0].p_type = PT_LOAD;
    ph[0].p_flags = wx_only_load ? (PF_W | PF_X) : (PF_R | PF_X);
    ph[0].p_offset = 0;
    ph[0].p_vaddr = 0x400000;
    ph[0].p_filesz = img.size();
    ph[0].p_memsz = img.size();
    ph[0].p_align = 0x1000;

    ph[1].p_type = PT_DYNAMIC;
    ph[1].p_flags = PF_R | PF_W;
    ph[1].p_offset = dyn_off;
    ph[1].p_vaddr = 0x400000 + dyn_off;
    ph[1].p_filesz = dyn_cnt * sizeof(Elf64_Dyn);
    ph[1].p_memsz = ph[1].p_filesz;
    ph[1].p_align = 8;

    ph[2].p_type = PT_GNU_STACK;
    ph[2].p_flags = dup_exec_stack ? (PF_R | PF_W | PF_X) : (PF_R | PF_W);
    ph[2].p_align = 16;

    if (dup_exec_stack) {
        ph[3].p_type = PT_GNU_STACK;
        ph[3].p_flags = PF_R | PF_W;
        ph[3].p_align = 16;
    }

    std::memcpy(img.data() + phdr_off, ph.data(), ph.size() * sizeof(Elf64_Phdr));

    std::vector<Elf64_Dyn> dyns;
    Elf64_Dyn d1{}; d1.d_tag = DT_STRTAB; d1.d_un.d_ptr = 0x400000 + str_off; dyns.push_back(d1);
    Elf64_Dyn d2{}; d2.d_tag = DT_STRSZ; d2.d_un.d_val = strtab.size(); dyns.push_back(d2);
    if (!rpath_str.empty()) {
        Elf64_Dyn d3{}; d3.d_tag = DT_RUNPATH; d3.d_un.d_val = rpath_off; dyns.push_back(d3);
    }
    Elf64_Dyn dnull{}; dnull.d_tag = DT_NULL; dyns.push_back(dnull);
    std::memcpy(img.data() + dyn_off, dyns.data(), dyns.size() * sizeof(Elf64_Dyn));
    std::memcpy(img.data() + str_off, strtab.data(), strtab.size());
    return img;
}

int main() {
    using namespace sentinel;

    // 1. NIST FIPS 180-4 SHA-256 test vectors (including 56B/112B boundaries & nullptr/0 update)
    assert(digest_to_hex(sha256_bytes(nullptr, 0)) ==
           "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    const char* abc = "abc";
    assert(digest_to_hex(sha256_bytes(reinterpret_cast<const uint8_t*>(abc), 3)) ==
           "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    {
        Sha256 h;
        const std::string v56 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        h.update_str(v56.substr(0, 10));
        h.update(nullptr, 0); // Must not trigger UBSan memcpy(nonnull)
        h.update_str(v56.substr(10));
        const auto d1 = digest_to_hex(h.finalize());
        const auto d2 = digest_to_hex(h.finalize()); // finalize() must be idempotent
        assert(d1 == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
        assert(d1 == d2);

        const std::string v112 =
            "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
            "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert(digest_to_hex(sha256_bytes(reinterpret_cast<const uint8_t*>(v112.data()), v112.size())) ==
               "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1");
    }
    std::cout << "[PASS] NIST FIPS 180-4 SHA-256 vectors (0B/3B/56B/112B + null-update + idempotent finalize)\n";

    // 2. RFC 6962 Binary Merkle Tree sensitivity & UTF-8 safe JSON escaping
    std::vector<Digest> leaves = {
        sha256_bytes(reinterpret_cast<const uint8_t*>("a"), 1),
        sha256_bytes(reinterpret_cast<const uint8_t*>("b"), 1),
        sha256_bytes(reinterpret_cast<const uint8_t*>("c"), 1),
    };
    const auto r1 = compute_merkle_root(leaves);
    leaves[1][0] ^= 0x01;
    const auto r2 = compute_merkle_root(leaves);
    assert(r1 != r2);
    {
        const std::string bad_utf8 = std::string("ok\xc3\xa9") + "\xff\xfe\x80\b\f\x7f";
        const std::string esc = json_escape(bad_utf8);
        assert(esc.find("ok\xc3\xa9") != std::string::npos);
        assert(esc.find("\\\\xff") != std::string::npos);
        assert(esc.find("\\b\\f\\u007f") != std::string::npos);
    }
    std::cout << "[PASS] RFC 6962 Merkle Tree tamper sensitivity & UTF-8 safe JSON escaping\n";

    // 3. Live ELF64 audit on /usr/bin + adversarial malformed ELF64 sanitizer checks
    const auto elf_js = audit_elf_directory_json("/usr/bin", 32);
    assert(elf_js.find("\"scanned\":") != std::string::npos);
    assert(elf_js.find("\"binaries\":[{") != std::string::npos);
    {
        char etmpl[] = "/tmp/sentinel_elf_test_XXXXXX";
        char* edir = ::mkdtemp(etmpl);
        assert(edir != nullptr);

        // 3a. Crafted e_phoff integer overflow (would OOB-read before Pass 1 fix)
        const std::string f_ovf = std::string(edir) + "/ovf_elf";
        write_bytes_file(f_ovf, build_synthetic_elf("", true, "", false, false, true));
        const auto j_ovf = audit_elf_directory_json(f_ovf, 1);
        assert(j_ovf.find("\"scanned\":1") != std::string::npos);

        // 3b. Unterminated .dynstr at EOF (would OOB-read in strcmp before Pass 1 fix)
        const std::string f_unterm = std::string(edir) + "/unterm_dynstr";
        write_bytes_file(f_unterm, build_synthetic_elf("__stack_chk_fail", false, "", false, false, false));
        const auto j_unterm = audit_elf_directory_json(f_unterm, 1);
        assert(j_unterm.find("\"canary\":true") != std::string::npos);

        // 3c. Unsafe RPATH variants (trailing colon, relative, /usr/lib/../../tmp) vs safe RPATH
        const std::string f_rp_bad = std::string(edir) + "/bad_rpath";
        write_bytes_file(f_rp_bad, build_synthetic_elf("", true, "/usr/lib:", false, false, false));
        assert(audit_elf_directory_json(f_rp_bad, 1).find("\"safe_rpath\":false") != std::string::npos);

        const std::string f_rp_trav = std::string(edir) + "/trav_rpath";
        write_bytes_file(f_rp_trav, build_synthetic_elf("", true, "/usr/lib/../../tmp/evil", false, false, false));
        assert(audit_elf_directory_json(f_rp_trav, 1).find("\"safe_rpath\":false") != std::string::npos);

        const std::string f_rp_ok = std::string(edir) + "/ok_rpath";
        write_bytes_file(f_rp_ok, build_synthetic_elf("", true, "/usr/lib/tmpfiles:/opt/app/lib", false, false, false));
        assert(audit_elf_directory_json(f_rp_ok, 1).find("\"safe_rpath\":true") != std::string::npos);

        // $ORIGIN inside /tmp resolves to /tmp/... (world-writable) -> must fail safe_rpath
        const std::string f_rp_orig_tmp = std::string(edir) + "/orig_tmp_rpath";
        write_bytes_file(f_rp_orig_tmp, build_synthetic_elf("", true, "$ORIGIN/../lib", false, false, false));
        assert(audit_elf_directory_json(f_rp_orig_tmp, 1).find("\"safe_rpath\":false") != std::string::npos);

        // 3d. Write+Exec (without Read) PT_LOAD must fail zero_rwx; duplicate PT_GNU_STACK (1st exec) must fail nx
        const std::string f_wx = std::string(edir) + "/wx_load";
        write_bytes_file(f_wx, build_synthetic_elf("", true, "", true, false, false));
        assert(audit_elf_directory_json(f_wx, 1).find("\"zero_rwx\":false") != std::string::npos);

        const std::string f_dup_nx = std::string(edir) + "/dup_nx";
        write_bytes_file(f_dup_nx, build_synthetic_elf("", true, "", false, false, false, true));
        assert(audit_elf_directory_json(f_dup_nx, 1).find("\"nx\":false") != std::string::npos);

        // 3e. Non-executable 0644 shared object (*.so.1) must still be audited in directory scan
        const std::string f_so = std::string(edir) + "/libdemo.so.1";
        write_bytes_file(f_so, build_synthetic_elf("", true, "/usr/lib", false, false, false));
        assert(::chmod(f_so.c_str(), 0644) == 0);
        assert(audit_elf_directory_json(edir, 16).find("libdemo.so.1") != std::string::npos);

        // 3f. Big-endian ELF64 rejected cleanly on little-endian host
        const std::string f_be = std::string(edir) + "/be_elf";
        write_bytes_file(f_be, build_synthetic_elf("", true, "", false, true, false));
        assert(audit_elf_directory_json(f_be, 1).find("\"scanned\":0") != std::string::npos);

        for (const auto& f : {f_ovf, f_unterm, f_rp_bad, f_rp_trav, f_rp_ok, f_rp_orig_tmp, f_wx, f_dup_nx, f_so, f_be}) {
            ::unlink(f.c_str());
        }
        ::rmdir(edir);
    }
    std::cout << "[PASS] Live ELF64 auditor + adversarial ELF64 bounds/RPATH/WX sanitizer checks (" << elf_js.size() << " B JSON)\n";

    // 4. Live /proc process forensics
    const auto proc_js = inspect_processes_json(128);
    assert(proc_js.find("\"processes\":[{") != std::string::npos);
    assert(inspect_processes_json(0).find("\"total\":0") != std::string::npos);
    std::cout << "[PASS] Live /proc process forensics (" << proc_js.size() << " B JSON)\n";

    // 5. Live /proc/net socket surface mapper
    const auto sock_js = inspect_sockets_json();
    assert(sock_js.find("\"sockets\":[") != std::string::npos);
    std::cout << "[PASS] Live /proc/net socket surface mapper (" << sock_js.size() << " B JSON)\n";

    // 6. FIM snapshot + tamper drift detection (regular file, symlink, non-UTF-8 filename)
    char tmpl[] = "/tmp/sentinel_fim_test_XXXXXX";
    char* tmpdir = ::mkdtemp(tmpl);
    assert(tmpdir != nullptr);
    const std::string f1 = std::string(tmpdir) + "/sshd_config";
    const std::string link1 = std::string(tmpdir) + "/evil_link";
    const std::string f_nonutf8 = std::string(tmpdir) + "/raw_\xff_name";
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

    // Symlink addition & target mutation must be tracked without following /dev/zero
    assert(::symlink("/dev/zero", link1.c_str()) == 0);
    const auto snap3 = snapshot_fim_directory_json(tmpdir, 64);
    assert(snap3 != snap2);
    assert(snap3.find("\"type\":\"symlink\"") != std::string::npos);
    assert(::unlink(link1.c_str()) == 0);
    assert(::symlink("/etc/passwd", link1.c_str()) == 0);
    const auto snap4 = snapshot_fim_directory_json(tmpdir, 64);
    assert(snap4 != snap3);

    // Non-UTF-8 filename must escape cleanly to valid ASCII/UTF-8 JSON
    {
        std::ofstream os(f_nonutf8);
        os << "bytes\n";
    }
    const auto snap5 = snapshot_fim_directory_json(tmpdir, 64);
    assert(snap5.find("raw_\\\\xff_name") != std::string::npos);

    ::unlink(f1.c_str());
    ::unlink(link1.c_str());
    ::unlink(f_nonutf8.c_str());
    ::rmdir(tmpdir);
    std::cout << "[PASS] Merkle-Rooted FIM snapshot, symlink drift & non-UTF-8 filename safety\n";

    std::cout << "ALL 6 NATIVE C++20 TESTS PASSED (ASan + UBSan CLEAN)!\n";
    return 0;
}
