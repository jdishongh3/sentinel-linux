// Native Zero-Dependency C++20 ELF64 Binary Hardening Auditor (<elf.h>, zero subprocesses!)
// Audits 8 modern Linux exploit-mitigation controls directly from ELF64 headers, program headers,
// dynamic tables, GNU notes (Intel CET IBT/SHSTK), and symbol tables.

#include "sha256_merkle.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <dirent.h>
#include <elf.h>
#include <fcntl.h>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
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

struct ScopedFd {
    int fd{-1};
    explicit ScopedFd(int f) noexcept : fd(f) {}
    ~ScopedFd() {
        if (fd >= 0) ::close(fd);
    }
    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;
};

static constexpr unsigned char host_elf_data_encoding() noexcept {
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
    return ELFDATA2MSB;
#else
    return ELFDATA2LSB;
#endif
}

static bool pread_exact(int fd, uint64_t file_size, uint64_t offset, uint8_t* dst, size_t len) {
    if (len == 0) return true;
    if (!dst || offset > file_size || len > file_size - offset) return false;
    constexpr uint64_t kMaxOff = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
    if (offset > kMaxOff || len > kMaxOff - offset) return false;

    size_t got = 0;
    while (got < len) {
        ssize_t n = ::pread(fd, dst + got, len - got, static_cast<off_t>(offset + got));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

static bool align_up_checked(size_t val, size_t align, size_t& out) noexcept {
    const size_t mask = align - 1u;
    if (val > std::numeric_limits<size_t>::max() - mask) return false;
    out = (val + mask) & ~mask;
    return true;
}

static bool vaddr_to_offset(const std::vector<Elf64_Phdr>& phdrs, uint64_t vaddr, uint64_t& out_off) {
    for (const auto& ph : phdrs) {
        if (ph.p_type == PT_LOAD && vaddr >= ph.p_vaddr && (vaddr - ph.p_vaddr) < ph.p_filesz) {
            const uint64_t delta = vaddr - ph.p_vaddr;
            if (delta <= std::numeric_limits<uint64_t>::max() - ph.p_offset) {
                out_off = ph.p_offset + delta;
                return true;
            }
        }
    }
    return false;
}

static void parse_gnu_property_notes(const uint8_t* data, size_t len, size_t align, bool& ibt, bool& shstk) {
    const size_t note_align = (align >= 8u) ? 8u : 4u;
    size_t pos = 0;
    while (len - pos >= 12u) {
        uint32_t namesz = 0, descsz = 0, type = 0;
        std::memcpy(&namesz, data + pos, 4);
        std::memcpy(&descsz, data + pos + 4, 4);
        std::memcpy(&type, data + pos + 8, 4);
        const size_t name_off = pos + 12u;
        if (namesz > len - name_off) break;

        size_t desc_off = 0;
        if (!align_up_checked(name_off + static_cast<size_t>(namesz), note_align, desc_off) ||
            desc_off > len || descsz > len - desc_off) {
            break;
        }
        const bool is_gnu = (namesz == 4u && std::memcmp(data + name_off, "GNU", 4) == 0);

        if (is_gnu && type == NT_GNU_PROPERTY_TYPE_0) {
            size_t p = desc_off;
            const size_t end = desc_off + static_cast<size_t>(descsz);
            while (end - p >= 8u) {
                uint32_t pr_type = 0, pr_datasz = 0;
                std::memcpy(&pr_type, data + p, 4);
                std::memcpy(&pr_datasz, data + p + 4, 4);
                p += 8u;
                if (pr_datasz > end - p) break;
                if (pr_type == GNU_PROPERTY_X86_FEATURE_1_AND && pr_datasz >= 4u) {
                    uint32_t feat = 0;
                    std::memcpy(&feat, data + p, 4);
                    if (feat & GNU_PROPERTY_X86_FEATURE_1_IBT) ibt = true;
                    if (feat & GNU_PROPERTY_X86_FEATURE_1_SHSTK) shstk = true;
                }
                size_t step = 0;
                if (!align_up_checked(static_cast<size_t>(pr_datasz), 8u, step) || step > end - p) {
                    break;
                }
                p += step;
            }
        }
        size_t next_pos = 0;
        if (!align_up_checked(desc_off + static_cast<size_t>(descsz), note_align, next_pos) ||
            next_pos <= pos || next_pos > len) {
            break;
        }
        pos = next_pos;
    }
}

static std::string normalize_abs_path(std::string_view p) {
    std::vector<std::string_view> parts;
    size_t i = 0;
    while (i < p.size()) {
        while (i < p.size() && p[i] == '/') ++i;
        size_t j = i;
        while (j < p.size() && p[j] != '/') ++j;
        if (j > i) {
            std::string_view tok = p.substr(i, j - i);
            if (tok == ".") {
                // skip
            } else if (tok == "..") {
                if (!parts.empty()) parts.pop_back();
            } else {
                parts.push_back(tok);
            }
        }
        i = j;
    }
    if (parts.empty()) return "/";
    std::string out;
    for (const auto& tok : parts) {
        out.push_back('/');
        out.append(tok.data(), tok.size());
    }
    return out;
}

static bool is_world_writable_prefix(std::string_view norm, std::string_view prefix) noexcept {
    return norm == prefix ||
           (norm.size() > prefix.size() &&
            norm.compare(0, prefix.size(), prefix) == 0 &&
            norm[prefix.size()] == '/');
}

static bool is_safe_rpath_list(std::string_view rp_str, std::string_view binary_dir) {
    if (rp_str.empty()) return false;
    size_t start = 0;
    while (true) {
        const size_t colon = rp_str.find(':', start);
        const std::string_view seg = (colon == std::string_view::npos)
            ? rp_str.substr(start)
            : rp_str.substr(start, colon - start);
        if (seg.empty()) return false;

        const bool is_abs = (seg.front() == '/');
        const bool is_origin_bare = (seg == "$ORIGIN" || seg == "${ORIGIN}");
        const bool is_origin_short = (seg.rfind("$ORIGIN/", 0) == 0);
        const bool is_origin_braced = (seg.rfind("${ORIGIN}/", 0) == 0);
        const bool is_origin = is_origin_bare || is_origin_short || is_origin_braced;
        if (!is_abs && !is_origin) return false;

        std::string resolved;
        if (is_abs) {
            resolved = normalize_abs_path(seg);
        } else {
            std::string_view suffix;
            if (is_origin_short) suffix = seg.substr(7u);       // includes leading '/'
            else if (is_origin_braced) suffix = seg.substr(9u); // includes leading '/'
            if (!binary_dir.empty() && binary_dir.front() == '/') {
                std::string combined(binary_dir);
                combined.append(suffix.data(), suffix.size());
                resolved = normalize_abs_path(combined);
            } else if (!suffix.empty()) {
                resolved = normalize_abs_path(suffix);
            }
        }
        if (!resolved.empty()) {
            if (is_world_writable_prefix(resolved, "/tmp") ||
                is_world_writable_prefix(resolved, "/var/tmp") ||
                is_world_writable_prefix(resolved, "/dev/shm") ||
                is_world_writable_prefix(resolved, "/run/shm")) {
                return false;
            }
        }
        if (colon == std::string_view::npos) break;
        start = colon + 1;
    }
    return true;
}

static bool is_shared_object_name(const char* name) noexcept {
    if (!name) return false;
    const std::string_view sv(name);
    if (sv.size() > 3u && sv.compare(sv.size() - 3u, 3u, ".so") == 0) {
        return true;
    }
    const size_t pos = sv.find(".so.");
    if (pos != std::string_view::npos && pos > 0u && pos + 4u < sv.size()) {
        const unsigned char ch = static_cast<unsigned char>(sv[pos + 4u]);
        return (ch >= '0' && ch <= '9');
    }
    return false;
}

ElfAuditResult audit_elf64_file(const std::string& path) {
    ElfAuditResult res;
    res.path = path;
    const auto slash = path.find_last_of('/');
    res.name = (slash == std::string::npos) ? path : path.substr(slash + 1);
    const std::string_view binary_dir = (slash == std::string::npos)
        ? std::string_view{}
        : ((slash == 0u) ? std::string_view{"/"} : std::string_view(path.data(), slash));

    ScopedFd sfd(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
    if (sfd.fd < 0) return res;

    struct stat st{};
    if (::fstat(sfd.fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < static_cast<off_t>(sizeof(Elf64_Ehdr))) {
        return res;
    }
    const uint64_t file_size = static_cast<uint64_t>(st.st_size);

    Elf64_Ehdr eh{};
    if (!pread_exact(sfd.fd, file_size, 0, reinterpret_cast<uint8_t*>(&eh), sizeof(eh))) {
        return res;
    }
    if (eh.e_ident[EI_MAG0] != ELFMAG0 || eh.e_ident[EI_MAG1] != ELFMAG1 ||
        eh.e_ident[EI_MAG2] != ELFMAG2 || eh.e_ident[EI_MAG3] != ELFMAG3 ||
        eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_ident[EI_DATA] != host_elf_data_encoding()) {
        return res;
    }
    // Only audit executables & PIE/shared binaries
    if (eh.e_type != ET_EXEC && eh.e_type != ET_DYN) {
        return res;
    }
    res.valid_elf64 = true;
    res.pie = (eh.e_type == ET_DYN);

    constexpr size_t kMaxPhdrBytes = 64u * 1024u;
    constexpr size_t kMaxNoteBytes = 1024u * 1024u;
    constexpr size_t kMaxDynBytes = 2u * 1024u * 1024u;
    constexpr size_t kMaxStrtabBytes = 8u * 1024u * 1024u;

    std::vector<Elf64_Phdr> phdrs;
    if (eh.e_phnum > 0 && eh.e_phentsize == sizeof(Elf64_Phdr)) {
        const size_t table_bytes = static_cast<size_t>(eh.e_phnum) * sizeof(Elf64_Phdr);
        if (table_bytes <= kMaxPhdrBytes &&
            eh.e_phoff <= file_size &&
            table_bytes <= file_size - eh.e_phoff) {
            phdrs.resize(eh.e_phnum);
            if (!pread_exact(sfd.fd, file_size, eh.e_phoff,
                             reinterpret_cast<uint8_t*>(phdrs.data()), table_bytes)) {
                phdrs.clear();
            }
        }
    }

    bool has_gnu_relro = false;
    bool has_bind_now = false;
    bool saw_gnu_stack = false;
    uint64_t dyn_off = 0, dyn_sz = 0;

    for (const auto& ph : phdrs) {
        if (ph.p_type == PT_LOAD) {
            if ((ph.p_flags & (PF_W | PF_X)) == (PF_W | PF_X)) {
                res.zero_rwx = false;
            }
        } else if (ph.p_type == PT_GNU_STACK) {
            if (!saw_gnu_stack) {
                saw_gnu_stack = true;
                res.nx_stack = ((ph.p_flags & PF_X) == 0);
            } else if (ph.p_flags & PF_X) {
                // Fail closed if any duplicate PT_GNU_STACK segment requests executable stack
                res.nx_stack = false;
            }
        } else if (ph.p_type == PT_GNU_RELRO) {
            has_gnu_relro = true;
        } else if (ph.p_type == PT_DYNAMIC) {
            dyn_off = ph.p_offset;
            dyn_sz = ph.p_filesz;
        } else if ((ph.p_type == PT_GNU_PROPERTY || ph.p_type == PT_NOTE) && eh.e_machine == EM_X86_64) {
            if (ph.p_filesz >= 12u && ph.p_filesz <= kMaxNoteBytes &&
                ph.p_offset <= file_size && ph.p_filesz <= file_size - ph.p_offset) {
                std::vector<uint8_t> note_buf(static_cast<size_t>(ph.p_filesz));
                if (pread_exact(sfd.fd, file_size, ph.p_offset, note_buf.data(), note_buf.size())) {
                    const size_t align = (ph.p_type == PT_GNU_PROPERTY) ? 8u : static_cast<size_t>(ph.p_align);
                    parse_gnu_property_notes(note_buf.data(), note_buf.size(), align, res.cet_ibt, res.cet_shstk);
                }
            }
        }
    }
    if (!saw_gnu_stack) {
        // Explicit PT_GNU_STACK without PF_X is required for full NX verification.
        res.nx_stack = false;
    }

    // Parse PT_DYNAMIC (section-header-independent!) for BIND_NOW, RPATH/RUNPATH, and DT_STRTAB
    uint64_t strtab_va = 0, strsz = 0;
    std::vector<uint64_t> rpath_offsets;
    if (dyn_sz >= sizeof(Elf64_Dyn) && dyn_off <= file_size && dyn_sz <= file_size - dyn_off) {
        const size_t dyn_bytes = static_cast<size_t>(std::min<uint64_t>(dyn_sz, kMaxDynBytes));
        std::vector<uint8_t> dyn_buf(dyn_bytes);
        if (pread_exact(sfd.fd, file_size, dyn_off, dyn_buf.data(), dyn_bytes)) {
            const size_t n_dyn = dyn_bytes / sizeof(Elf64_Dyn);
            for (size_t i = 0; i < n_dyn; ++i) {
                Elf64_Dyn d{};
                std::memcpy(&d, dyn_buf.data() + i * sizeof(Elf64_Dyn), sizeof(d));
                if (d.d_tag == DT_NULL) break;
                if (d.d_tag == DT_BIND_NOW) has_bind_now = true;
                if (d.d_tag == DT_FLAGS && (d.d_un.d_val & DF_BIND_NOW)) has_bind_now = true;
                if (d.d_tag == DT_FLAGS_1 && (d.d_un.d_val & DF_1_NOW)) has_bind_now = true;
                if (d.d_tag == DT_STRTAB) strtab_va = d.d_un.d_ptr;
                if (d.d_tag == DT_STRSZ) strsz = d.d_un.d_val;
                if (d.d_tag == DT_RPATH || d.d_tag == DT_RUNPATH) rpath_offsets.push_back(d.d_un.d_val);
            }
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
    if (strtab_va != 0 && strsz > 0 && strsz <= kMaxStrtabBytes &&
        vaddr_to_offset(phdrs, strtab_va, strtab_off) &&
        strtab_off <= file_size && strsz <= file_size - strtab_off) {
        const size_t limit = static_cast<size_t>(strsz);
        std::vector<uint8_t> str_buf(limit);
        if (pread_exact(sfd.fd, file_size, strtab_off, str_buf.data(), limit)) {
            const char* str_base = reinterpret_cast<const char*>(str_buf.data());

            for (uint64_t roff : rpath_offsets) {
                if (roff < limit) {
                    const char* rp = str_base + roff;
                    const size_t max_len = limit - static_cast<size_t>(roff);
                    const size_t rlen = strnlen(rp, max_len);
                    const std::string_view rp_sv(rp, rlen);
                    if (!res.rpath_value.empty()) res.rpath_value += ":";
                    res.rpath_value.append(rp_sv.data(), rp_sv.size());
                    if (!is_safe_rpath_list(rp_sv, binary_dir)) {
                        res.safe_rpath = false;
                    }
                } else {
                    res.safe_rpath = false;
                }
            }

            // Walk NUL-terminated symbol names in .dynstr using bounds-safe string_view
            size_t p = 0;
            while (p < limit) {
                const char* raw_sym = str_base + p;
                const size_t rem = limit - p;
                const size_t slen = strnlen(raw_sym, rem);
                if (slen > 0) {
                    const std::string_view sym(raw_sym, slen);
                    if (sym == "__stack_chk_fail" ||
                        sym == "__stack_chk_fail_local" ||
                        sym == "__stack_chk_guard") {
                        res.canary = true;
                    } else if (slen > 6u && sym[0] == '_' && sym[1] == '_' &&
                               sym.compare(slen - 4u, 4u, "_chk") == 0) {
                        res.fortify = true;
                    }
                }
                if (slen >= rem) break;
                p += slen + 1u;
            }
        }
    } else if (!rpath_offsets.empty()) {
        // RPATH/RUNPATH present in PT_DYNAMIC but string table unresolvable -> fail closed
        res.safe_rpath = false;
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
            if (::lstat(full.c_str(), &est) == 0 && S_ISREG(est.st_mode) &&
                ((est.st_mode & 0111) || is_shared_object_name(ent->d_name))) {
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
    uint64_t score_sum = 0;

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
        score_sum += static_cast<uint64_t>(r.score);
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
