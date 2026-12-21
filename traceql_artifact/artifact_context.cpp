#include "traceql_artifact/artifact_context.h"
#include "traceql_base/sha256.h"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>

#if defined(_WIN32)
#define TRACEQL_POPEN _popen
#define TRACEQL_PCLOSE _pclose
#else
#define TRACEQL_POPEN popen
#define TRACEQL_PCLOSE pclose
#endif

namespace traceql {

    namespace {

        std::string shellQuoteArg(const std::string &s) {
            std::string out = "'";
            for (char c : s) {
                if (c == '\'') {
                    out += "'\\''";
                } else {
                    out.push_back(c);
                }
            }
            out.push_back('\'');
            return out;
        }

        std::string runReadCmd(const std::string &cmd) {
            FILE *fp = TRACEQL_POPEN(cmd.c_str(), "r");
            if (fp == nullptr) {
                return {};
            }
            std::string out;
            char buf[4096];
            while (size_t n = std::fread(buf, 1, sizeof(buf), fp)) {
                out.append(buf, n);
            }
            TRACEQL_PCLOSE(fp);
            return out;
        }

        void detectMagicFormat(const std::string &path, std::string &format) {
            std::ifstream ifs(path, std::ios::binary);
            if (!ifs.is_open()) {
                return;
            }
            unsigned char magic[4]{};
            ifs.read(reinterpret_cast<char *>(magic), 4);
            if (ifs.gcount() < 4) {
                return;
            }
            if (magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F') {
                format = "elf";
            } else if (magic[0] == 'M' && magic[1] == 'Z') {
                format = "pe";
            } else if ((magic[0] == 0xcf && magic[1] == 0xfa && magic[2] == 0xed && magic[3] == 0xfe) ||
                       (magic[0] == 0xfe && magic[1] == 0xed && magic[2] == 0xfa && magic[3] == 0xcf) ||
                       (magic[0] == 0xca && magic[1] == 0xfe && magic[2] == 0xba && magic[3] == 0xbe)) {
                format = "macho";
            }
        }

        void probeElfContext(ArtifactContext &ctx) {
            const std::string qpath = shellQuoteArg(ctx.artifact_path);
            std::string readelf_out = runReadCmd("llvm-readelf -h -S -l -d --wide " + qpath + " 2>/dev/null");
            if (readelf_out.empty()) {
                readelf_out = runReadCmd("readelf -h -S -l -d --wide " + qpath + " 2>/dev/null");
            }
            if (readelf_out.empty()) {
                return;
            }
            ctx.security.probed = true;
            bool in_sections = false;
            bool has_relro = false;
            bool has_bind_now = false;
            bool has_symtab = false;

            std::istringstream iss(readelf_out);
            std::string line;
            while (std::getline(iss, line)) {
                if (line.find("Machine:") != std::string::npos) {
                    const size_t colon = line.find(':');
                    if (colon != std::string::npos) {
                        std::string m = line.substr(colon + 1);
                        const size_t first = m.find_first_not_of(" \t");
                        if (first != std::string::npos) {
                            ctx.arch = m.substr(first);
                        }
                    }
                } else if (line.find("Type:") != std::string::npos && line.find("DYN") != std::string::npos) {
                    ctx.security.pie = true;
                } else if (line.find("Section Headers:") != std::string::npos) {
                    in_sections = true;
                } else if (line.find("Program Headers:") != std::string::npos) {
                    in_sections = false;
                } else if (in_sections && line.find(']') != std::string::npos) {
                    // Format: [ N] name TYPE ADDR OFF SIZE ...
                    const size_t close = line.find(']');
                    std::istringstream lss(line.substr(close + 1));
                    std::string sname, stype, saddr, soff, ssize_hex;
                    if (lss >> sname >> stype >> saddr >> soff >> ssize_hex) {
                        if (sname == ".symtab") {
                            has_symtab = true;
                        }
                        if (!sname.empty() && sname[0] == '.') {
                            try {
                                const uint64_t sz = std::stoull(ssize_hex, nullptr, 16);
                                ctx.sections.push_back({sname, sz});
                            } catch (...) {
                            }
                        }
                    }
                } else if (line.find("LOAD ") != std::string::npos) {
                    // llvm-readelf -l --wide: LOAD Offset VirtAddr PhysAddr FileSiz MemSiz Flg Align
                    std::istringstream lss(line);
                    std::string tok;
                    std::string last_tok;
                    while (lss >> tok) {
                        last_tok = tok;
                    }
                    if (!last_tok.empty() && last_tok.rfind("0x", 0) == 0) {
                        try {
                            const uint64_t al = std::stoull(last_tok, nullptr, 16);
                            if (al > 0) {
                                ctx.alignment.probed = true;
                                ctx.alignment.source = "elf-pt-load";
                                if (ctx.alignment.min_load_align == 0 || al < ctx.alignment.min_load_align) {
                                    ctx.alignment.min_load_align = al;
                                }
                            }
                        } catch (...) {
                        }
                    }
                } else if (line.find("GNU_STACK") != std::string::npos) {
                    if (line.find("RWE") == std::string::npos && line.find("RW ") != std::string::npos) {
                        ctx.security.nx = true;
                    }
                } else if (line.find("GNU_RELRO") != std::string::npos) {
                    has_relro = true;
                } else if (line.find("BIND_NOW") != std::string::npos) {
                    has_bind_now = true;
                } else if (line.find("(RPATH)") != std::string::npos || line.find("(RUNPATH)") != std::string::npos) {
                    ctx.security.has_rpath = true;
                    const size_t lb = line.find('[');
                    const size_t rb = line.find(']');
                    if (lb != std::string::npos && rb != std::string::npos && rb > lb) {
                        ctx.security.rpath_value = line.substr(lb + 1, rb - lb - 1);
                    }
                }
            }

            ctx.security.partial_relro = has_relro;
            ctx.security.full_relro = has_relro && has_bind_now;
            ctx.security.stripped = !has_symtab;

            for (const std::string &sym : ctx.deps.imported_symbols) {
                if (sym.find("__stack_chk_fail") != std::string::npos) {
                    ctx.security.stack_canary = true;
                    break;
                }
            }
        }

        void probeMachOContext(ArtifactContext &ctx) {
            const std::string qpath = shellQuoteArg(ctx.artifact_path);
            const std::string otool_out = runReadCmd("otool -hv -l " + qpath + " 2>/dev/null");
            if (otool_out.empty()) {
                return;
            }
            ctx.security.probed = true;
            std::istringstream iss(otool_out);
            std::string line;
            std::string cur_seg;
            while (std::getline(iss, line)) {
                if (line.find("PIE") != std::string::npos) {
                    ctx.security.pie = true;
                }
                if (line.find("ALLOW_STACK_EXECUTION") == std::string::npos && line.find("MH_MAGIC") != std::string::npos) {
                    ctx.security.nx = true;
                }
                if (line.find("LC_RPATH") != std::string::npos) {
                    ctx.security.has_rpath = true;
                }
                if (line.find("segname ") != std::string::npos) {
                    const size_t pos = line.find("segname ");
                    cur_seg = line.substr(pos + 8);
                    const size_t sp = cur_seg.find_first_of(" \t");
                    if (sp != std::string::npos) {
                        cur_seg.resize(sp);
                    }
                } else if (line.find("sectname ") != std::string::npos) {
                    const size_t pos = line.find("sectname ");
                    std::string sname = line.substr(pos + 9);
                    const size_t sp = sname.find_first_of(" \t");
                    if (sp != std::string::npos) {
                        sname.resize(sp);
                    }
                    std::string sz_line;
                    if (std::getline(iss, sz_line) && std::getline(iss, sz_line)) {
                        // size 0x...
                        const size_t sz_pos = sz_line.find("0x");
                        if (sz_pos != std::string::npos) {
                            try {
                                const uint64_t sz = std::stoull(sz_line.substr(sz_pos), nullptr, 16);
                                ctx.sections.push_back({sname, sz});
                            } catch (...) {
                            }
                        }
                    }
                }
            }
            for (const std::string &sym : ctx.deps.imported_symbols) {
                if (sym.find("__stack_chk_fail") != std::string::npos) {
                    ctx.security.stack_canary = true;
                    break;
                }
            }
        }

        void probePeContext(ArtifactContext &ctx) {
            const std::string qpath = shellQuoteArg(ctx.artifact_path);
            const std::string out = runReadCmd("llvm-objdump -h -p " + qpath + " 2>/dev/null");
            if (out.empty()) {
                return;
            }
            ctx.security.probed = true;
            std::istringstream iss(out);
            std::string line;
            while (std::getline(iss, line)) {
                if (line.find("DYNAMIC_BASE") != std::string::npos) {
                    ctx.security.pie = true;
                }
                if (line.find("NX_COMPAT") != std::string::npos) {
                    ctx.security.nx = true;
                }
                if (line.find("SectionAlignment") != std::string::npos) {
                    std::istringstream lss(line);
                    std::string key, val;
                    if (lss >> key >> val) {
                        try {
                            const uint64_t al = std::stoull(val, nullptr, 16);
                            if (al > 0) {
                                ctx.alignment.probed = true;
                                ctx.alignment.source = "pe-section";
                                ctx.alignment.min_load_align = al;
                            }
                        } catch (...) {
                        }
                    }
                } else if (line.find("FileAlignment") != std::string::npos) {
                    std::istringstream lss(line);
                    std::string key, val;
                    if (lss >> key >> val) {
                        try {
                            ctx.alignment.file_align = std::stoull(val, nullptr, 16);
                        } catch (...) {
                        }
                    }
                }
                std::istringstream lss(line);
                std::string idx, sname, size_hex;
                if (lss >> idx >> sname >> size_hex) {
                    if (!sname.empty() && sname[0] == '.') {
                        try {
                            const uint64_t sz = std::stoull(size_hex, nullptr, 16);
                            ctx.sections.push_back({sname, sz});
                        } catch (...) {
                        }
                    }
                }
            }
        }

    } // namespace

    uint64_t ArtifactContext::sectionSize(std::string_view name) const noexcept {
        for (const ArtifactSectionInfo &sec : sections) {
            if (sec.name == name) {
                return sec.size_bytes;
            }
        }
        return 0;
    }

    nlohmann::json ArtifactContext::toJson() const {
        nlohmann::json sec_arr = nlohmann::json::array();
        for (const ArtifactSectionInfo &s : sections) {
            sec_arr.push_back({{"name", s.name}, {"size_bytes", s.size_bytes}});
        }
        return {
            {"artifact_path", artifact_path},
            {"format", format},
            {"arch", arch},
            {"size_bytes", size_bytes},
            {"sha256", sha256},
            {"sections", std::move(sec_arr)},
            {"deps",
             {
                 {"needed_libs", deps.needed_libs},
                 {"unused_libs", deps.unused_libs},
                 {"unresolved_imports", deps.unresolved_imports},
                 {"project_lib_count", deps.project_lib_count},
                 {"external_lib_count", deps.external_lib_count},
                 {"imported_count", deps.imported_symbols.size()},
             }},
            {"security",
             {
                 {"probed", security.probed},
                 {"pie", security.pie},
                 {"nx", security.nx},
                 {"full_relro", security.full_relro},
                 {"partial_relro", security.partial_relro},
                 {"stack_canary", security.stack_canary},
                 {"stripped", security.stripped},
                 {"has_rpath", security.has_rpath},
                 {"rpath_value", security.rpath_value},
             }},
            {"alignment",
             {
                 {"probed", alignment.probed},
                 {"min_load_align", alignment.min_load_align},
                 {"file_align", alignment.file_align},
                 {"source", alignment.source},
             }},
        };
    }

    std::string computeFileSha256(const std::string &path) {
        return sha256File(path);
    }

    ArtifactContext buildArtifactContext(const std::string &artifact_path, const std::string &project_build_dir) {
        ArtifactContext ctx;
        ctx.artifact_path = artifact_path;

        std::error_code ec;
        if (!std::filesystem::is_regular_file(artifact_path, ec)) {
            return ctx;
        }
        ctx.size_bytes = static_cast<uint64_t>(std::filesystem::file_size(artifact_path, ec));
        ctx.sha256 = computeFileSha256(artifact_path);
        detectMagicFormat(artifact_path, ctx.format);
        ctx.deps = extractBinaryDependencies(artifact_path, project_build_dir);
        if (ctx.format == "elf") {
            probeElfContext(ctx);
        } else if (ctx.format == "macho") {
            probeMachOContext(ctx);
        } else if (ctx.format == "pe") {
            probePeContext(ctx);
        }
        return ctx;
    }

} // namespace traceql
