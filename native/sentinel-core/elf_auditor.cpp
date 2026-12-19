// Native Zero-Dependency C++20 ELF64 Binary Hardening Auditor (<elf.h>, zero subprocesses!)
// Audits 8 modern Linux exploit-mitigation controls directly from ELF64 headers, program headers,
// dynamic tables, GNU notes (Intel CET IBT/SHSTK), and symbol tables.

#include "sha256_merkle.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <dirent.h>
#include <elf.h>
#include <fcntl.h>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#ifndef PT_GNU_PROPERTY
#define PT_GNU_PROPERTY 0x6474e553u
#endif
#ifndef NT_GNU_PROPERTY_TYPE_0
#define NT_GNU_PROPERTY_TYPE_0 5u
#endif
#ifndef GNU_PROPERTY_X86_FEATURE_1_AND
#define GNU_PROPERTY_X86_FEATURE_1_AND 0xc0000002u
#endif
#ifndef GNU_PROPERTY_X86_FEATURE_1_IBT
#define GNU_PROPERTY_X86_FEATURE_1_IBT 0x00000001u
#endif
#ifndef GNU_PROPERTY_X86_FEATURE_1_SHSTK
#define GNU_PROPERTY_X86_FEATURE_1_SHSTK 0x00000002u
#endif

namespace sentinel {

struct ElfAuditResult {
    std::string path;
    std::string name;
    bool valid_elf64{false};
    bool pie{false};
    bool nx_stack{false};
    std::string relro{"None"}; // Full, Partial, None
    bool canary{false};
    bool fortify{false};
    bool zero_rwx{true};
    bool cet_ibt{false};
    bool cet_shstk{false};
    bool safe_rpath{true};
    std::string rpath_value;
    int score{0};
    std::string grade{"F"};
};

static bool read_file_bounded(const std::string& path, std::vector<uint8_t>& out, size_t max_bytes) {
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < static_cast<off_t>(sizeof(Elf64_Ehdr))) {
        ::close(fd);
        return false;
    }
    const size_t to_read = std::min<size_t>(static_cast<size_t>(st.st_size), max_bytes);
    out.resize(to_read);
    size_t got = 0;
    while (got < to_read) {
        ssize_t n = ::read(fd, out.data() + got, to_read - got);
        if (n <= 0) break;
        got += static_cast<size_t>(n);
    }
    ::close(fd);
    out.resize(got);
    return got >= sizeof(Elf64_Ehdr);
}

static bool vaddr_to_offset(const std::vector<Elf64_Phdr>& phdrs, uint64_t vaddr, uint64_t& out_off) {
    for (const auto& ph : phdrs) {
        if (ph.p_type == PT_LOAD && vaddr >= ph.p_vaddr && vaddr < ph.p_vaddr + ph.p_filesz) {
            out_off = ph.p_offset + (vaddr - ph.p_vaddr);
            return true;
        }
    }
    return false;
}

static void parse_gnu_property_notes(const uint8_t* data, size_t len, size_t align, bool& ibt, bool& shstk) {
    const size_t mask = (align >= 8) ? 7u : 3u;
    size_t pos = 0;
    while (pos + 12 <= len) {
        uint32_t namesz = 0, descsz = 0, type = 0;
        std::memcpy(&namesz, data + pos, 4);
        std::memcpy(&descsz, data + pos + 4, 4);
        std::memcpy(&type, data + pos + 8, 4);
        pos += 12;
        const size_t name_end = pos + namesz;
        const size_t desc_off = (name_end + mask) & ~mask;
        if (desc_off > len || descsz > len - desc_off) break;
        bool is_gnu = (namesz == 4 && std::memcmp(data + pos, "GNU", 4) == 0);

        if (is_gnu && type == NT_GNU_PROPERTY_TYPE_0) {
            size_t p = desc_off;
            const size_t end = desc_off + descsz;
            while (p + 8 <= end) {
                uint32_t pr_type = 0, pr_datasz = 0;
                std::memcpy(&pr_type, data + p, 4);
                std::memcpy(&pr_datasz, data + p + 4, 4);
                p += 8;
                if (pr_datasz > end - p) break;
                if (pr_type == GNU_PROPERTY_X86_FEATURE_1_AND && pr_datasz >= 4) {
                    uint32_t feat = 0;
                    std::memcpy(&feat, data + p, 4);
                    if (feat & GNU_PROPERTY_X86_FEATURE_1_IBT) ibt = true;
                    if (feat & GNU_PROPERTY_X86_FEATURE_1_SHSTK) shstk = true;
                }
                p = (p + pr_datasz + 7u) & ~7u;
            }
        }
        pos = (desc_off + descsz + mask) & ~mask;
    }
}

ElfAuditResult audit_elf64_file(const std::string& path) {
    ElfAuditResult res;
    res.path = path;
    const auto slash = path.find_last_of('/');
    res.name = (slash == std::string::npos) ? path : path.substr(slash + 1);

    std::vector<uint8_t> buf;
    // Read up to 16 MB for full section/symbol inspection
    if (!read_file_bounded(path, buf, 16u * 1024u * 1024u)) {
        return res;
    }
    if (buf.size() < sizeof(Elf64_Ehdr)) return res;

    Elf64_Ehdr eh{};
    std::memcpy(&eh, buf.data(), sizeof(eh));
    if (eh.e_ident[EI_MAG0] != ELFMAG0 || eh.e_ident[EI_MAG1] != ELFMAG1 ||
        eh.e_ident[EI_MAG2] != ELFMAG2 || eh.e_ident[EI_MAG3] != ELFMAG3 ||
        eh.e_ident[EI_CLASS] != ELFCLASS64) {
        return res;
    }
    // Only audit executables & PIE/shared binaries
    if (eh.e_type != ET_EXEC && eh.e_type != ET_DYN) {
        return res;
    }
    res.valid_elf64 = true;
    res.pie = (eh.e_type == ET_DYN);

    std::vector<Elf64_Phdr> phdrs;
    if (eh.e_phnum > 0 && eh.e_phentsize == sizeof(Elf64_Phdr)) {
        const size_t table_end = static_cast<size_t>(eh.e_phoff) + static_cast<size_t>(eh.e_phnum) * sizeof(Elf64_Phdr);
        if (table_end <= buf.size()) {
            phdrs.resize(eh.e_phnum);
            std::memcpy(phdrs.data(), buf.data() + eh.e_phoff, eh.e_phnum * sizeof(Elf64_Phdr));
        }
    }

    bool has_gnu_relro = false;
    bool has_bind_now = false;
    bool saw_gnu_stack = false;
    uint64_t dyn_off = 0, dyn_sz = 0;

    for (const auto& ph : phdrs) {
        if (ph.p_type == PT_LOAD) {
            if ((ph.p_flags & (PF_R | PF_W | PF_X)) == (PF_R | PF_W | PF_X)) {
                res.zero_rwx = false;
            }
        } else if (ph.p_type == PT_GNU_STACK) {
            saw_gnu_stack = true;
            res.nx_stack = ((ph.p_flags & PF_X) == 0);
        } else if (ph.p_type == PT_GNU_RELRO) {
            has_gnu_relro = true;
        } else if (ph.p_type == PT_DYNAMIC) {
            dyn_off = ph.p_offset;
            dyn_sz = ph.p_filesz;
        } else if (ph.p_type == PT_GNU_PROPERTY || ph.p_type == PT_NOTE) {
            if (ph.p_offset < buf.size() && ph.p_filesz <= buf.size() - ph.p_offset) {
                const size_t align = (ph.p_type == PT_GNU_PROPERTY) ? 8u : static_cast<size_t>(ph.p_align);
                parse_gnu_property_notes(buf.data() + ph.p_offset, static_cast<size_t>(ph.p_filesz), align, res.cet_ibt, res.cet_shstk);
            }
        }
    }
    if (!saw_gnu_stack) {
        // Default x86-64/aarch64 Linux kernel treats missing PT_GNU_STACK as non-exec on modern kernels,
        // but explicit PT_GNU_STACK without PF_X is preferred; mark false if missing.
        res.nx_stack = false;
    }

    // Parse PT_DYNAMIC (section-header-independent!) for BIND_NOW, RPATH/RUNPATH, and DT_STRTAB
    uint64_t strtab_va = 0, strsz = 0;
    std::vector<uint64_t> rpath_offsets;
    if (dyn_sz >= sizeof(Elf64_Dyn) && dyn_off < buf.size() && dyn_sz <= buf.size() - dyn_off) {
        const size_t n_dyn = static_cast<size_t>(dyn_sz) / sizeof(Elf64_Dyn);
        for (size_t i = 0; i < n_dyn; ++i) {
            Elf64_Dyn d{};
            std::memcpy(&d, buf.data() + dyn_off + i * sizeof(Elf64_Dyn), sizeof(d));
            if (d.d_tag == DT_NULL) break;
            if (d.d_tag == DT_BIND_NOW) has_bind_now = true;
            if (d.d_tag == DT_FLAGS && (d.d_un.d_val & DF_BIND_NOW)) has_bind_now = true;
            if (d.d_tag == DT_FLAGS_1 && (d.d_un.d_val & DF_1_NOW)) has_bind_now = true;
            if (d.d_tag == DT_STRTAB) strtab_va = d.d_un.d_ptr;
            if (d.d_tag == DT_STRSZ) strsz = d.d_un.d_val;
            if (d.d_tag == DT_RPATH || d.d_tag == DT_RUNPATH) rpath_offsets.push_back(d.d_un.d_val);
        }
    }

    if (has_gnu_relro && has_bind_now) {
        res.relro = "Full";
    } else if (has_gnu_relro) {
        res.relro = "Partial";
    } else {
        res.relro = "None";
    }

    // Inspect DT_STRTAB (via PT_LOAD mapping) for canary (__stack_chk_fail), FORTIFY (*_chk), and RPATH
    uint64_t strtab_off = 0;
    if (strtab_va != 0 && strsz > 0 && vaddr_to_offset(phdrs, strtab_va, strtab_off) &&
        strtab_off < buf.size() && strsz <= buf.size() - strtab_off) {
        const char* str_base = reinterpret_cast<const char*>(buf.data() + strtab_off);
        const size_t limit = static_cast<size_t>(strsz);

        for (uint64_t roff : rpath_offsets) {
            if (roff < limit) {
                const char* rp = str_base + roff;
                size_t max_len = limit - static_cast<size_t>(roff);
                size_t rlen = strnlen(rp, max_len);
                std::string rp_str(rp, rlen);
                if (!res.rpath_value.empty()) res.rpath_value += ":";
                res.rpath_value += rp_str;
                if (rp_str.find("/tmp") != std::string::npos ||
                    rp_str.find("./") != std::string::npos ||
                    rp_str == "." ||
                    rp_str.find("::") != std::string::npos) {
                    res.safe_rpath = false;
                }
            }
        }

        // Walk NUL-terminated symbol names in .dynstr
        size_t p = 0;
        while (p < limit) {
            const char* sym = str_base + p;
            size_t slen = strnlen(sym, limit - p);
            if (slen > 0) {
                if (std::strcmp(sym, "__stack_chk_fail") == 0 ||
                    std::strcmp(sym, "__stack_chk_guard") == 0) {
                    res.canary = true;
                } else if (slen > 6 && sym[0] == '_' && sym[1] == '_' &&
                           std::memcmp(sym + slen - 4, "_chk", 4) == 0 &&
                           std::strcmp(sym, "__stack_chk_fail") != 0) {
                    res.fortify = true;
                }
            }
            p += slen + 1;
        }
    }

    // Compute transparent 0..100 hardening score across all 8 mitigations
    int sc = 0;
    if (res.pie) sc += 20;
    if (res.nx_stack) sc += 15;
    if (res.relro == "Full") sc += 20;
    else if (res.relro == "Partial") sc += 8;
    if (res.canary) sc += 15;
    if (res.fortify) sc += 10;
    if (res.zero_rwx) sc += 10;
    if (res.cet_ibt || res.cet_shstk) sc += 5;
    if (res.safe_rpath) sc += 5;
    res.score = sc;

    if (sc >= 95) res.grade = "A+";
    else if (sc >= 85) res.grade = "A";
    else if (sc >= 75) res.grade = "B";
    else if (sc >= 60) res.grade = "C";
    else if (sc >= 45) res.grade = "D";
    else res.grade = "F";

    return res;
}

std::string audit_elf_directory_json(const std::string& dir_path, size_t max_files) {
    const auto t0 = std::chrono::steady_clock::now();
    std::vector<std::string> candidates;

    struct stat st{};
    if (::stat(dir_path.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
        candidates.push_back(dir_path);
    } else if (DIR* dir = ::opendir(dir_path.c_str())) {
        while (struct dirent* ent = ::readdir(dir)) {
            if (ent->d_name[0] == '.') continue;
            std::string full = dir_path;
            if (!full.empty() && full.back() != '/') full.push_back('/');
            full += ent->d_name;
            struct stat est{};
            if (::lstat(full.c_str(), &est) == 0 && S_ISREG(est.st_mode) && (est.st_mode & 0111)) {
                candidates.push_back(std::move(full));
            }
        }
        ::closedir(dir);
    }
    std::sort(candidates.begin(), candidates.end());

    std::vector<ElfAuditResult> results;
    results.reserve(std::min(candidates.size(), max_files));

    size_t c_pie = 0, c_nx = 0, c_full_relro = 0, c_canary = 0, c_fortify = 0;
    size_t c_zero_rwx = 0, c_cet = 0, c_safe_rpath = 0;
    int score_sum = 0;

    for (const auto& p : candidates) {
        if (results.size() >= max_files) break;
        auto r = audit_elf64_file(p);
        if (!r.valid_elf64) continue;
        if (r.pie) ++c_pie;
        if (r.nx_stack) ++c_nx;
        if (r.relro == "Full") ++c_full_relro;
        if (r.canary) ++c_canary;
        if (r.fortify) ++c_fortify;
        if (r.zero_rwx) ++c_zero_rwx;
        if (r.cet_ibt || r.cet_shstk) ++c_cet;
        if (r.safe_rpath) ++c_safe_rpath;
        score_sum += r.score;
        results.push_back(std::move(r));
    }

    const double elapsed_ms = std::chrono::duration<double, std::milli>(
        std::chrono::steady_clock::now() - t0).count();
    const size_t n = results.size();
    const double avg_score = (n > 0) ? (static_cast<double>(score_sum) / static_cast<double>(n)) : 0.0;

    std::ostringstream js;
    js << "{\"directory\":\"" << json_escape(dir_path) << "\""
       << ",\"scanned\":" << n
       << ",\"elapsed_ms\":" << std::fixed << std::setprecision(2) << elapsed_ms
       << ",\"avg_score\":" << std::fixed << std::setprecision(1) << avg_score
       << ",\"controls\":{"
       << "\"pie\":" << c_pie
       << ",\"nx_stack\":" << c_nx
       << ",\"full_relro\":" << c_full_relro
       << ",\"canary\":" << c_canary
       << ",\"fortify\":" << c_fortify
       << ",\"zero_rwx\":" << c_zero_rwx
       << ",\"cet\":" << c_cet
       << ",\"safe_rpath\":" << c_safe_rpath
       << "},\"binaries\":[";

    for (size_t i = 0; i < results.size(); ++i) {
        const auto& r = results[i];
        if (i > 0) js << ",";
        js << "{\"name\":\"" << json_escape(r.name) << "\""
           << ",\"path\":\"" << json_escape(r.path) << "\""
           << ",\"pie\":" << (r.pie ? "true" : "false")
           << ",\"nx\":" << (r.nx_stack ? "true" : "false")
           << ",\"relro\":\"" << r.relro << "\""
           << ",\"canary\":" << (r.canary ? "true" : "false")
           << ",\"fortify\":" << (r.fortify ? "true" : "false")
           << ",\"zero_rwx\":" << (r.zero_rwx ? "true" : "false")
           << ",\"cet_ibt\":" << (r.cet_ibt ? "true" : "false")
           << ",\"cet_shstk\":" << (r.cet_shstk ? "true" : "false")
           << ",\"safe_rpath\":" << (r.safe_rpath ? "true" : "false")
           << ",\"score\":" << r.score
           << ",\"grade\":\"" << r.grade << "\"}";
    }
    js << "]}";
    return js.str();
}

} // namespace sentinel
