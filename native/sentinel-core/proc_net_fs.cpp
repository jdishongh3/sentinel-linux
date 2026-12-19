// Native Zero-Dependency C++20 Linux Live /proc Process Forensics, Socket Surface Mapper,
// Mount Hardening Auditor, Persistence Triage & Merkle-Rooted File Integrity Monitor (FIM).
// Strictly read-only inspection of local Linux kernel interfaces (/proc, /sys, /etc).

#include "sha256_merkle.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <dirent.h>
#include <fstream>
#include <iomanip>
#include <limits.h>
#include <map>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace sentinel {

static bool is_numeric_str(const char* s) {
    if (!s || !*s) return false;
    for (; *s; ++s) {
        if (!std::isdigit(static_cast<unsigned char>(*s))) return false;
    }
    return true;
}

static std::string read_symlink_str(const std::string& path) {
    char buf[PATH_MAX];
    ssize_t n = ::readlink(path.c_str(), buf, sizeof(buf) - 1);
    if (n <= 0) return "";
    buf[n] = '\0';
    return std::string(buf);
}

// =============================================================================
// 1. Live /proc Process Forensics & Memory-Protection Inspector
// =============================================================================

struct ProcInfo {
    int pid{0};
    int ppid{0};
    int uid{-1};
    std::string name;
    std::string exe;
    int seccomp{0};        // 0=disabled, 1=strict, 2=filter
    int no_new_privs{0};
    uint64_t cap_eff{0};
    uint64_t rss_kb{0};
    int rwx_regions{0};
    bool deleted_exe{false};
    bool memfd_exe{false};
    bool tmp_exe{false};
    int risk_score{0};
    std::string risk_level{"LOW"};
};

std::string inspect_processes_json(size_t max_procs) {
    const auto t0 = std::chrono::steady_clock::now();
    std::vector<ProcInfo> procs;

    if (DIR* dir = ::opendir("/proc")) {
        while (struct dirent* ent = ::readdir(dir)) {
            if (!is_numeric_str(ent->d_name)) continue;
            if (procs.size() >= max_procs) break;

            ProcInfo pi;
            pi.pid = std::atoi(ent->d_name);
            const std::string base = std::string("/proc/") + ent->d_name;

            std::ifstream st_file(base + "/status");
            if (!st_file.is_open()) continue;
            std::string line;
            while (std::getline(st_file, line)) {
                if (line.rfind("Name:", 0) == 0) {
                    size_t p = line.find_first_not_of(" \t", 5);
                    if (p != std::string::npos) pi.name = line.substr(p);
                } else if (line.rfind("PPid:", 0) == 0) {
                    pi.ppid = std::atoi(line.c_str() + 5);
                } else if (line.rfind("Uid:", 0) == 0) {
                    pi.uid = std::atoi(line.c_str() + 4);
                } else if (line.rfind("Seccomp:", 0) == 0) {
                    pi.seccomp = std::atoi(line.c_str() + 8);
                } else if (line.rfind("NoNewPrivs:", 0) == 0) {
                    pi.no_new_privs = std::atoi(line.c_str() + 11);
                } else if (line.rfind("CapEff:", 0) == 0) {
                    size_t p = line.find_first_not_of(" \t", 7);
                    if (p != std::string::npos) {
                        pi.cap_eff = std::strtoull(line.c_str() + p, nullptr, 16);
                    }
                } else if (line.rfind("VmRSS:", 0) == 0) {
                    pi.rss_kb = std::strtoull(line.c_str() + 6, nullptr, 10);
                }
            }

            // Skip kernel worker threads (kthreadd & children) to focus on real userland processes
            if (pi.pid == 2 || pi.ppid == 2) continue;

            pi.exe = read_symlink_str(base + "/exe");
            if (pi.exe.find("(deleted)") != std::string::npos) pi.deleted_exe = true;
            if (pi.exe.find("memfd:") != std::string::npos) pi.memfd_exe = true;
            if (pi.exe.rfind("/tmp/", 0) == 0 || pi.exe.rfind("/dev/shm/", 0) == 0) pi.tmp_exe = true;

            // Count RWX memory regions in /proc/[pid]/maps (when readable by current UID)
            std::ifstream maps_file(base + "/maps");
            if (maps_file.is_open()) {
                std::string mline;
                int lines_checked = 0;
                while (lines_checked < 400 && std::getline(maps_file, mline)) {
                    ++lines_checked;
                    size_t sp = mline.find(' ');
                    if (sp != std::string::npos && sp + 4 < mline.size()) {
                        if (mline[sp + 1] == 'r' && mline[sp + 2] == 'w' && mline[sp + 3] == 'x') {
                            ++pi.rwx_regions;
                        }
                    }
                }
            }

            // Compute defensive risk posture score (higher = needs stronger sandboxing/triage)
            int risk = 0;
            if (pi.memfd_exe) risk += 55;
            if (pi.deleted_exe) risk += 40;
            if (pi.tmp_exe) risk += 35;
            if (pi.rwx_regions > 0) risk += std::min(30, pi.rwx_regions * 10);
            if (pi.uid == 0 && pi.cap_eff != 0) risk += 15;
            if (pi.seccomp == 0 && !pi.exe.empty()) risk += 10;
            if (pi.no_new_privs == 0 && !pi.exe.empty()) risk += 5;
            pi.risk_score = std::min(100, risk);

            if (pi.risk_score >= 60) pi.risk_level = "CRITICAL";
            else if (pi.risk_score >= 35) pi.risk_level = "HIGH";
            else if (pi.risk_score >= 20) pi.risk_level = "ELEVATED";
            else pi.risk_level = "LOW";

            procs.push_back(std::move(pi));
        }
        ::closedir(dir);
    }

    // Sort descending by risk_score, then RSS
    std::sort(procs.begin(), procs.end(), [](const ProcInfo& a, const ProcInfo& b) {
        if (a.risk_score != b.risk_score) return a.risk_score > b.risk_score;
        return a.rss_kb > b.rss_kb;
    });

    size_t seccomp_cnt = 0, nnp_cnt = 0, rwx_cnt = 0, deleted_cnt = 0, non_root_cnt = 0;
    for (const auto& p : procs) {
        if (p.seccomp > 0) ++seccomp_cnt;
        if (p.no_new_privs > 0) ++nnp_cnt;
        if (p.rwx_regions > 0) ++rwx_cnt;
        if (p.deleted_exe || p.memfd_exe) ++deleted_cnt;
        if (p.uid > 0) ++non_root_cnt;
    }

    const double elapsed_ms = std::chrono::duration<double, std::milli>(
        std::chrono::steady_clock::now() - t0).count();

    std::ostringstream js;
    js << "{\"total\":" << procs.size()
       << ",\"elapsed_ms\":" << std::fixed << std::setprecision(2) << elapsed_ms
       << ",\"summary\":{"
       << "\"seccomp_protected\":" << seccomp_cnt
       << ",\"no_new_privs\":" << nnp_cnt
       << ",\"with_rwx_pages\":" << rwx_cnt
       << ",\"deleted_or_memfd\":" << deleted_cnt
       << ",\"non_root\":" << non_root_cnt
       << "},\"processes\":[";

    for (size_t i = 0; i < procs.size(); ++i) {
        const auto& p = procs[i];
        if (i > 0) js << ",";
        js << "{\"pid\":" << p.pid
           << ",\"ppid\":" << p.ppid
           << ",\"uid\":" << p.uid
           << ",\"name\":\"" << json_escape(p.name) << "\""
           << ",\"exe\":\"" << json_escape(p.exe) << "\""
           << ",\"seccomp\":" << p.seccomp
           << ",\"no_new_privs\":" << p.no_new_privs
           << ",\"cap_eff\":\"0x" << std::hex << p.cap_eff << std::dec << "\""
           << ",\"rss_kb\":" << p.rss_kb
           << ",\"rwx_regions\":" << p.rwx_regions
           << ",\"deleted_exe\":" << (p.deleted_exe ? "true" : "false")
           << ",\"memfd_exe\":" << (p.memfd_exe ? "true" : "false")
           << ",\"risk_score\":" << p.risk_score
           << ",\"risk_level\":\"" << p.risk_level << "\"}";
    }
    js << "]}";
    return js.str();
}

// =============================================================================
// 2. Live /proc/net/{tcp,tcp6,udp} Socket Listening Surface Mapper
// =============================================================================

struct SocketEntry {
    std::string proto;
    std::string local_addr;
    uint16_t port{0};
    std::string state;
    uint64_t inode{0};
    int uid{-1};
    int pid{0};
    std::string proc_name;
    bool wildcard{false};
};

static std::string decode_ipv4_hex(const std::string& hex_ip) {
    uint32_t raw = static_cast<uint32_t>(std::strtoul(hex_ip.c_str(), nullptr, 16));
    struct in_addr addr{};
    addr.s_addr = raw;
    char buf[INET_ADDRSTRLEN]{};
    ::inet_ntop(AF_INET, &addr, buf, sizeof(buf));
    return std::string(buf);
}

static std::string decode_ipv6_hex(const std::string& hex_ip) {
    if (hex_ip.size() != 32) return hex_ip;
    struct in6_addr addr{};
    for (int w = 0; w < 4; ++w) {
        uint32_t word = static_cast<uint32_t>(std::strtoul(hex_ip.substr(w * 8, 8).c_str(), nullptr, 16));
        std::memcpy(&addr.s6_addr[w * 4], &word, 4);
    }
    char buf[INET6_ADDRSTRLEN]{};
    ::inet_ntop(AF_INET6, &addr, buf, sizeof(buf));
    return std::string(buf);
}

static void parse_proc_net(
    const std::string& path,
    const std::string& proto,
    bool is_v6,
    bool tcp_listen_only,
    const std::unordered_map<uint64_t, std::pair<int, std::string>>& inode_map,
    std::vector<SocketEntry>& out) {

    std::ifstream f(path);
    if (!f.is_open()) return;
    std::string line;
    std::getline(f, line); // skip header
    while (std::getline(f, line)) {
        std::istringstream iss(line);
        std::string sl, local_ep, rem_ep, st_hex, tx_rx, tr_tm, retr, uid_s, timeout_s, inode_s;
        if (!(iss >> sl >> local_ep >> rem_ep >> st_hex >> tx_rx >> tr_tm >> retr >> uid_s >> timeout_s >> inode_s)) {
            continue;
        }
        // TCP LISTEN = 0A; UDP listening/bound = 07
        if (tcp_listen_only && st_hex != "0A") continue;
        if (!tcp_listen_only && st_hex != "07") continue;

        size_t colon = local_ep.find(':');
        if (colon == std::string::npos) continue;
        std::string ip_hex = local_ep.substr(0, colon);
        uint16_t port = static_cast<uint16_t>(std::strtoul(local_ep.substr(colon + 1).c_str(), nullptr, 16));

        SocketEntry se;
        se.proto = proto;
        se.local_addr = is_v6 ? decode_ipv6_hex(ip_hex) : decode_ipv4_hex(ip_hex);
        se.port = port;
        se.state = tcp_listen_only ? "LISTEN" : "UNCONN";
        se.uid = std::atoi(uid_s.c_str());
        se.inode = std::strtoull(inode_s.c_str(), nullptr, 10);
        se.wildcard = (se.local_addr == "0.0.0.0" || se.local_addr == "::");

        auto it = inode_map.find(se.inode);
        if (it != inode_map.end()) {
            se.pid = it->second.first;
            se.proc_name = it->second.second;
        }
        out.push_back(std::move(se));
    }
}

std::string inspect_sockets_json() {
    // Map socket inodes to (pid, comm) for readable /proc/[pid]/fd entries
    std::unordered_map<uint64_t, std::pair<int, std::string>> inode_map;
    if (DIR* pdir = ::opendir("/proc")) {
        while (struct dirent* ent = ::readdir(pdir)) {
            if (!is_numeric_str(ent->d_name)) continue;
            int pid = std::atoi(ent->d_name);
            std::string comm;
            {
                std::ifstream cf(std::string("/proc/") + ent->d_name + "/comm");
                std::getline(cf, comm);
            }
            const std::string fd_dir_path = std::string("/proc/") + ent->d_name + "/fd";
            if (DIR* fdir = ::opendir(fd_dir_path.c_str())) {
                while (struct dirent* fent = ::readdir(fdir)) {
                    if (fent->d_name[0] == '.') continue;
                    std::string target = read_symlink_str(fd_dir_path + "/" + fent->d_name);
                    if (target.rfind("socket:[", 0) == 0) {
                        uint64_t ino = std::strtoull(target.c_str() + 8, nullptr, 10);
                        inode_map[ino] = {pid, comm};
                    }
                }
                ::closedir(fdir);
            }
        }
        ::closedir(pdir);
    }

    std::vector<SocketEntry> sockets;
    parse_proc_net("/proc/net/tcp", "tcp", false, true, inode_map, sockets);
    parse_proc_net("/proc/net/tcp6", "tcp6", true, true, inode_map, sockets);
    parse_proc_net("/proc/net/udp", "udp", false, false, inode_map, sockets);
    parse_proc_net("/proc/net/udp6", "udp6", true, false, inode_map, sockets);

    std::sort(sockets.begin(), sockets.end(), [](const SocketEntry& a, const SocketEntry& b) {
        if (a.wildcard != b.wildcard) return a.wildcard > b.wildcard;
        return a.port < b.port;
    });

    size_t wildcard_cnt = 0;
    for (const auto& s : sockets) {
        if (s.wildcard) ++wildcard_cnt;
    }

    std::ostringstream js;
    js << "{\"total\":" << sockets.size()
       << ",\"wildcard_exposed\":" << wildcard_cnt
       << ",\"sockets\":[";
    for (size_t i = 0; i < sockets.size(); ++i) {
        const auto& s = sockets[i];
        if (i > 0) js << ",";
        js << "{\"proto\":\"" << s.proto << "\""
           << ",\"local_addr\":\"" << json_escape(s.local_addr) << "\""
           << ",\"port\":" << s.port
           << ",\"state\":\"" << s.state << "\""
           << ",\"uid\":" << s.uid
           << ",\"pid\":" << s.pid
           << ",\"process\":\"" << json_escape(s.proc_name.empty() ? "(restricted/kernel)" : s.proc_name) << "\""
           << ",\"wildcard\":" << (s.wildcard ? "true" : "false") << "}";
    }
    js << "]}";
    return js.str();
}

// =============================================================================
// 3. Merkle-Rooted File Integrity Monitoring (FIM) Snapshotter
// =============================================================================

struct FimRecord {
    std::string rel_path;
    uint64_t size{0};
    uint32_t mode{0};
    std::string sha256_hex;
    Digest leaf_digest{};
};

static void walk_fim_dir(
    const std::string& root,
    const std::string& cur_dir,
    size_t max_files,
    std::vector<FimRecord>& out) {

    if (out.size() >= max_files) return;
    DIR* dir = ::opendir(cur_dir.c_str());
    if (!dir) return;

    std::vector<std::string> names;
    while (struct dirent* ent = ::readdir(dir)) {
        if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0) continue;
        names.emplace_back(ent->d_name);
    }
    ::closedir(dir);
    std::sort(names.begin(), names.end());

    for (const auto& name : names) {
        if (out.size() >= max_files) break;
        std::string full = cur_dir + "/" + name;
        struct stat st{};
        if (::lstat(full.c_str(), &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            walk_fim_dir(root, full, max_files, out);
        } else if (S_ISREG(st.st_mode)) {
            std::ifstream f(full, std::ios::binary);
            if (!f.is_open()) continue;
            Sha256 fh;
            uint8_t chunk[8192];
            while (f.good()) {
                f.read(reinterpret_cast<char*>(chunk), sizeof(chunk));
                std::streamsize n = f.gcount();
                if (n > 0) fh.update(chunk, static_cast<size_t>(n));
            }
            const Digest file_hash = fh.finalize();

            std::string rel = (full.size() > root.size() + 1) ? full.substr(root.size() + 1) : name;
            const uint32_t perm = static_cast<uint32_t>(st.st_mode & 07777u);

            // Leaf commitment binds relative path + permissions + size + file SHA-256
            Sha256 lh;
            lh.update_str(rel);
            char meta[64];
            std::snprintf(meta, sizeof(meta), "|%04o|%llu|", perm, static_cast<unsigned long long>(st.st_size));
            lh.update_str(meta);
            lh.update(file_hash.data(), 32);

            FimRecord rec;
            rec.rel_path = std::move(rel);
            rec.size = static_cast<uint64_t>(st.st_size);
            rec.mode = perm;
            rec.sha256_hex = digest_to_hex(file_hash);
            rec.leaf_digest = lh.finalize();
            out.push_back(std::move(rec));
        }
    }
}

std::string snapshot_fim_directory_json(const std::string& dir_path, size_t max_files) {
    const auto t0 = std::chrono::steady_clock::now();
    std::string clean_root = dir_path;
    while (clean_root.size() > 1 && clean_root.back() == '/') clean_root.pop_back();

    std::vector<FimRecord> records;
    walk_fim_dir(clean_root, clean_root, max_files, records);
    std::sort(records.begin(), records.end(), [](const FimRecord& a, const FimRecord& b) {
        return a.rel_path < b.rel_path;
    });

    std::vector<Digest> leaves;
    leaves.reserve(records.size());
    for (const auto& r : records) leaves.push_back(r.leaf_digest);
    const Digest root = compute_merkle_root(leaves);

    const double elapsed_ms = std::chrono::duration<double, std::milli>(
        std::chrono::steady_clock::now() - t0).count();

    std::ostringstream js;
    js << "{\"directory\":\"" << json_escape(clean_root) << "\""
       << ",\"file_count\":" << records.size()
       << ",\"elapsed_ms\":" << std::fixed << std::setprecision(2) << elapsed_ms
       << ",\"merkle_root\":\"" << digest_to_hex(root) << "\""
       << ",\"files\":[";
    for (size_t i = 0; i < records.size(); ++i) {
        const auto& r = records[i];
        if (i > 0) js << ",";
        char oct[16];
        std::snprintf(oct, sizeof(oct), "%04o", r.mode);
        js << "{\"path\":\"" << json_escape(r.rel_path) << "\""
           << ",\"size\":" << r.size
           << ",\"mode\":\"" << oct << "\""
           << ",\"sha256\":\"" << r.sha256_hex << "\"}";
    }
    js << "]}";
    return js.str();
}

} // namespace sentinel
