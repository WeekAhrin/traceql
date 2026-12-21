#include "traceql_codegen/codegen_analyzer.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <sstream>

#if defined(TRACEQL_HAS_ZYDIS) && TRACEQL_HAS_ZYDIS
#include <Zydis/Zydis.h>
#endif

#if defined(TRACEQL_HAS_CAPSTONE) && TRACEQL_HAS_CAPSTONE
#include <capstone/capstone.h>
#endif

#if defined(_WIN32)
#include <io.h>
#define TRACEQL_POPEN _popen
#define TRACEQL_PCLOSE _pclose
#else
#include <unistd.h>
#define TRACEQL_POPEN popen
#define TRACEQL_PCLOSE pclose
#endif

namespace traceql {

    namespace {

        [[nodiscard]] std::string toLowerCopy(std::string_view s) {
            std::string out;
            out.reserve(s.size());
            for (unsigned char ch : s) {
                out.push_back(static_cast<char>(std::tolower(ch)));
            }
            return out;
        }

        [[nodiscard]] std::string_view trimView(std::string_view s) noexcept {
            while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
                s.remove_prefix(1);
            }
            while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
                s.remove_suffix(1);
            }
            return s;
        }

        [[nodiscard]] bool isHexDigit(char c) noexcept {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        }

        [[nodiscard]] bool isIdentChar(char c) noexcept {
            return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
        }

        [[nodiscard]] bool parseHexU64(std::string_view s, uint64_t &out) noexcept {
            if (s.empty()) {
                return false;
            }
            uint64_t val = 0;
            for (char c : s) {
                if (!isHexDigit(c)) {
                    return false;
                }
                val <<= 4;
                if (c >= '0' && c <= '9') {
                    val |= static_cast<uint64_t>(c - '0');
                } else if (c >= 'a' && c <= 'f') {
                    val |= static_cast<uint64_t>(c - 'a' + 10);
                } else {
                    val |= static_cast<uint64_t>(c - 'A' + 10);
                }
            }
            out = val;
            return true;
        }

        [[nodiscard]] PerfSeverity toPerfSeverity(std::string_view sev) noexcept {
            const std::string lower = toLowerCopy(sev);
            if (lower == "critical") {
                return PerfSeverity::Critical;
            }
            if (lower == "error" || lower == "high") {
                return PerfSeverity::High;
            }
            if (lower == "warn" || lower == "warning" || lower == "medium") {
                return PerfSeverity::Medium;
            }
            if (lower == "low") {
                return PerfSeverity::Low;
            }
            if (lower == "info") {
                return PerfSeverity::Info;
            }
            return PerfSeverity::Medium;
        }

        [[nodiscard]] std::string shellQuote(std::string_view arg) {
#if defined(_WIN32)
            std::string quoted = "\"";
            for (char c : arg) {
                if (c == '"') {
                    quoted += "\\\"";
                } else {
                    quoted.push_back(c);
                }
            }
            quoted.push_back('"');
            return quoted;
#else
            std::string quoted = "'";
            for (char c : arg) {
                if (c == '\'') {
                    quoted += "'\\''";
                } else {
                    quoted.push_back(c);
                }
            }
            quoted.push_back('\'');
            return quoted;
#endif
        }

        [[nodiscard]] bool isSafeToolName(std::string_view name) noexcept {
            if (name.empty()) {
                return false;
            }
            for (unsigned char c : name) {
                if (!(std::isalnum(c) || c == '-' || c == '_' || c == '.')) {
                    return false;
                }
            }
            return true;
        }

        [[nodiscard]] bool isExecutableFile(const std::filesystem::path &candidate) noexcept {
            std::error_code ec;
            if (!std::filesystem::is_regular_file(candidate, ec) || ec) {
                return false;
            }
#if defined(_WIN32)
            return true;
#else
            return ::access(candidate.c_str(), X_OK) == 0;
#endif
        }

        [[nodiscard]] std::string captureCommand(const std::string &cmd) {
            std::string output;
            FILE *pipe = TRACEQL_POPEN(cmd.c_str(), "r");
            if (!pipe) {
                return output;
            }
            std::array<char, 4096> buf{};
            while (const size_t n = std::fread(buf.data(), 1, buf.size(), pipe)) {
                output.append(buf.data(), n);
            }
            (void)TRACEQL_PCLOSE(pipe);
            return output;
        }

        [[nodiscard]] bool parseFunctionHeader(std::string_view line, uint64_t &addr, std::string &name) {
            const std::string_view trimmed = trimView(line);
            const size_t lt = trimmed.find('<');
            const size_t gt = trimmed.rfind(">:");
            if (lt == std::string_view::npos || gt == std::string_view::npos || gt <= lt + 1) {
                return false;
            }
            const std::string_view addr_part = trimView(trimmed.substr(0, lt));
            if (!parseHexU64(addr_part, addr)) {
                return false;
            }
            name.assign(trimmed.substr(lt + 1, gt - lt - 1));
            return true;
        }

        struct ParsedInsn {
            uint64_t addr{0};
            uint32_t byte_size{0};
            std::string mnemonic;
            std::string operands;
        };

        [[nodiscard]] bool isTwoHexByte(std::string_view tok) noexcept {
            return tok.size() == 2 && isHexDigit(tok[0]) && isHexDigit(tok[1]);
        }

        [[nodiscard]] bool isFourByteHexWord(std::string_view tok) noexcept {
            if (tok.size() != 8) {
                return false;
            }
            for (char c : tok) {
                if (!isHexDigit(c)) {
                    return false;
                }
            }
            return true;
        }

        [[nodiscard]] bool parseInsnLine(std::string_view line, ParsedInsn &out) {
            out = {};
            const std::string_view trimmed = trimView(line);
            if (trimmed.empty()) {
                return false;
            }
            const size_t colon = trimmed.find(':');
            if (colon == std::string_view::npos || colon == 0) {
                return false;
            }
            if (!parseHexU64(trimmed.substr(0, colon), out.addr)) {
                return false;
            }

            std::string_view rest = trimView(trimmed.substr(colon + 1));
            if (rest.empty()) {
                return false;
            }

            // Consume encoding bytes (either space-separated 2-hex bytes for x86, or 8-hex word for ARM64).
            uint32_t bytes = 0;
            bool saw_encoding = false;
            while (!rest.empty()) {
                const size_t ws = rest.find_first_of(" \t");
                const std::string_view tok =
                    ws == std::string_view::npos ? rest : rest.substr(0, ws);
                if (isTwoHexByte(tok)) {
                    bytes += 1;
                    saw_encoding = true;
                } else if (!saw_encoding && isFourByteHexWord(tok)) {
                    bytes = 4;
                    saw_encoding = true;
                } else {
                    break;
                }
                rest = ws == std::string_view::npos ? std::string_view{} : trimView(rest.substr(ws));
            }

            if (!saw_encoding || bytes == 0) {
                return false;
            }
            out.byte_size = bytes;

            // Continuation line containing only overflow hex bytes (no mnemonic).
            if (rest.empty()) {
                return true;
            }

            const size_t mn_ws = rest.find_first_of(" \t");
            const std::string_view mn =
                mn_ws == std::string_view::npos ? rest : rest.substr(0, mn_ws);
            out.mnemonic = toLowerCopy(mn);

            if (mn_ws != std::string_view::npos) {
                std::string_view ops = trimView(rest.substr(mn_ws));
                // Strip trailing line comments (`;` or `//`), preserving ARM64 `#imm`.
                if (const size_t semi = ops.find(';'); semi != std::string_view::npos) {
                    ops = trimView(ops.substr(0, semi));
                }
                if (const size_t slash = ops.find("//"); slash != std::string_view::npos) {
                    ops = trimView(ops.substr(0, slash));
                }
                out.operands = toLowerCopy(ops);
            }
            return true;
        }

        [[nodiscard]] bool isConditionalJump(std::string_view mn) noexcept {
            static constexpr std::array<std::string_view, 20> kJcc = {
                "je", "jne", "jl", "jle", "jg", "jge", "ja", "jae", "jb", "jbe",
                "js", "jns", "jo", "jno", "jp", "jnp", "jz", "jnz", "jc", "jnc",
            };
            return std::find(kJcc.begin(), kJcc.end(), mn) != kJcc.end();
        }

        [[nodiscard]] bool isXmmCalleeSaveSpill(std::string_view mn, std::string_view ops) noexcept {
            if (mn != "movaps" && mn != "vmovaps" && mn != "movdqa" && mn != "vmovdqa") {
                return false;
            }
            const bool touches_rsp = ops.find("[rsp") != std::string_view::npos ||
                                     ops.find("(%rsp") != std::string_view::npos;
            if (!touches_rsp) {
                return false;
            }
            // Match xmm6..xmm15 as standalone register tokens.
            size_t pos = 0;
            while ((pos = ops.find("xmm", pos)) != std::string_view::npos) {
                if (pos > 0 && isIdentChar(ops[pos - 1])) {
                    pos += 3;
                    continue;
                }
                size_t num_start = pos + 3;
                size_t num_end = num_start;
                while (num_end < ops.size() && std::isdigit(static_cast<unsigned char>(ops[num_end]))) {
                    ++num_end;
                }
                if (num_end > num_start && (num_end == ops.size() || !isIdentChar(ops[num_end]))) {
                    int reg_num = 0;
                    for (size_t i = num_start; i < num_end; ++i) {
                        reg_num = reg_num * 10 + (ops[i] - '0');
                    }
                    if (reg_num >= 6 && reg_num <= 15) {
                        return true;
                    }
                }
                pos = num_end;
            }
            return false;
        }

        [[nodiscard]] bool usesYmmOrZmm(std::string_view ops) noexcept {
            for (const std::string_view prefix : {"ymm", "zmm"}) {
                size_t pos = 0;
                while ((pos = ops.find(prefix, pos)) != std::string_view::npos) {
                    if (pos == 0 || !isIdentChar(ops[pos - 1])) {
                        const size_t d = pos + prefix.size();
                        if (d < ops.size() && std::isdigit(static_cast<unsigned char>(ops[d]))) {
                            return true;
                        }
                    }
                    pos += prefix.size();
                }
            }
            return false;
        }

        [[nodiscard]] bool isLlscInsn(std::string_view mn) noexcept {
            static constexpr std::array<std::string_view, 12> kLlsc = {
                "ldxr", "stxr", "ldaxr", "stlxr",
                "ldxrb", "stxrb", "ldaxrb", "stlxrb",
                "ldxrh", "stxrh", "ldaxrh", "stlxrh",
            };
            return std::find(kLlsc.begin(), kLlsc.end(), mn) != kLlsc.end();
        }

        struct Arm64MemOp {
            bool valid{false};
            bool is_store{false};
            uint32_t reg_bytes{0};
            std::string base_reg;
            int64_t offset{0};
        };

        [[nodiscard]] bool parseArm64MemOp(std::string_view mn, std::string_view ops, Arm64MemOp &out) {
            out = {};
            if (mn != "ldr" && mn != "str") {
                return false;
            }
            out.is_store = (mn == "str");
            const std::string_view trimmed = trimView(ops);
            if (trimmed.empty()) {
                return false;
            }
            if (trimmed.front() == 'x' || trimmed.front() == 'd') {
                out.reg_bytes = 8;
            } else if (trimmed.front() == 'w' || trimmed.front() == 's') {
                out.reg_bytes = 4;
            } else {
                return false;
            }

            const size_t lb = trimmed.find('[');
            const size_t rb = trimmed.find(']', lb == std::string_view::npos ? 0 : lb);
            if (lb == std::string_view::npos || rb == std::string_view::npos || rb <= lb + 1) {
                return false;
            }
            // Skip pre/post-indexed addressing forms (`]!` or `], #imm`).
            if (rb + 1 < trimmed.size()) {
                const std::string_view after = trimView(trimmed.substr(rb + 1));
                if (!after.empty()) {
                    return false;
                }
            }

            const std::string_view inside = trimView(trimmed.substr(lb + 1, rb - lb - 1));
            const size_t comma = inside.find(',');
            if (comma == std::string_view::npos) {
                out.base_reg.assign(inside);
                out.offset = 0;
                out.valid = !out.base_reg.empty();
                return out.valid;
            }
            out.base_reg.assign(trimView(inside.substr(0, comma)));
            std::string_view off_str = trimView(inside.substr(comma + 1));
            if (off_str.empty() || off_str.front() != '#') {
                return false;
            }
            off_str.remove_prefix(1);
            off_str = trimView(off_str);
            if (off_str.empty()) {
                return false;
            }

            int sign = 1;
            if (off_str.front() == '-') {
                sign = -1;
                off_str.remove_prefix(1);
            } else if (off_str.front() == '+') {
                off_str.remove_prefix(1);
            }

            int64_t val = 0;
            if (off_str.size() > 2 && off_str[0] == '0' && off_str[1] == 'x') {
                uint64_t uval = 0;
                if (!parseHexU64(off_str.substr(2), uval)) {
                    return false;
                }
                val = static_cast<int64_t>(uval);
            } else {
                for (char c : off_str) {
                    if (!std::isdigit(static_cast<unsigned char>(c))) {
                        return false;
                    }
                    val = val * 10 + (c - '0');
                }
            }
            out.offset = sign * val;
            out.valid = !out.base_reg.empty();
            return out.valid;
        }

        [[nodiscard]] std::string formatHex(uint64_t v) {
            std::ostringstream oss;
            oss << "0x" << std::hex << v;
            return oss.str();
        }

    } // namespace

    bool CodegenAnalyzer::isToolAvailable(std::string_view tool_name) noexcept {
        try {
            if (!isSafeToolName(tool_name)) {
                return false;
            }
            const char *path_env = std::getenv("PATH");
            if (!path_env || path_env[0] == '\0') {
                return false;
            }
#if defined(_WIN32)
            constexpr char kSep = ';';
#else
            constexpr char kSep = ':';
#endif
            const std::string_view path_sv(path_env);
            size_t start = 0;
            while (start <= path_sv.size()) {
                const size_t sep = path_sv.find(kSep, start);
                const std::string_view dir = sep == std::string_view::npos
                                                 ? path_sv.substr(start)
                                                 : path_sv.substr(start, sep - start);
                if (!dir.empty()) {
                    const std::filesystem::path candidate = std::filesystem::path(dir) / tool_name;
                    if (isExecutableFile(candidate)) {
                        return true;
                    }
#if defined(_WIN32)
                    if (candidate.extension().empty()) {
                        std::filesystem::path with_exe = candidate;
                        with_exe += ".exe";
                        if (isExecutableFile(with_exe)) {
                            return true;
                        }
                    }
#endif
                }
                if (sep == std::string_view::npos) {
                    break;
                }
                start = sep + 1;
            }
            return false;
        } catch (...) {
            return false;
        }
    }

    std::string CodegenAnalyzer::runMcaOnSnippet(std::string_view asm_snippet, std::string_view mcpu) {
        if (asm_snippet.empty() || !isToolAvailable("llvm-mca")) {
            return {};
        }
        std::error_code ec;
        const std::filesystem::path tmp_path =
            std::filesystem::temp_directory_path(ec) / "traceql_mca_snippet.s";
        if (ec) {
            return {};
        }
        {
            FILE *fp = std::fopen(tmp_path.string().c_str(), "wb");
            if (!fp) {
                return {};
            }
            (void)std::fwrite(asm_snippet.data(), 1, asm_snippet.size(), fp);
            (void)std::fclose(fp);
        }

        std::string cmd = "llvm-mca";
        if (!mcpu.empty() && isSafeToolName(mcpu)) {
            cmd += " -mcpu=";
            cmd += std::string(mcpu);
        }
        cmd += ' ';
        cmd += shellQuote(tmp_path.string());
        cmd += " 2>&1";

        std::string out = captureCommand(cmd);
        std::filesystem::remove(tmp_path, ec);
        return out;
    }

    CodegenAnalysisResult CodegenAnalyzer::analyzeBinary(const std::filesystem::path &binary_path,
                                                         const RuleRegistry &rules,
                                                         std::string_view hot_filter,
                                                         uint32_t max_icache_bytes) {
        CodegenAnalysisResult result;

        std::string tool;
        std::string flags;
        if (isToolAvailable("llvm-objdump")) {
            tool = "llvm-objdump";
            flags = "-d --demangle";
        } else if (isToolAvailable("objdump")) {
            tool = "objdump";
            flags = "-d -C";
        } else {
            result.tool_available = false;
            result.notes = "Neither llvm-objdump nor objdump found on PATH.";
            return result;
        }

        result.tool_available = true;
        result.tool_used = tool;

        std::error_code ec;
        if (!std::filesystem::exists(binary_path, ec) || ec) {
            result.notes = "Binary path does not exist: " + binary_path.string();
            return result;
        }

        const std::string cmd = tool + " " + flags + " " + shellQuote(binary_path.string()) + " 2>&1";
        const std::string disasm = captureCommand(cmd);
        if (disasm.empty()) {
            result.notes = tool + " produced no disassembly output for " + binary_path.string();
            return result;
        }

        result = analyzeDisassembly(disasm, binary_path.string(), rules, hot_filter, max_icache_bytes);
        result.tool_available = true;
        result.tool_used = tool;
        if (isToolAvailable("llvm-mca")) {
            if (!result.notes.empty()) {
                result.notes += " ";
            }
            result.notes += "llvm-mca is available on PATH.";
        }
        return result;
    }

    CodegenAnalysisResult CodegenAnalyzer::analyzeDisassembly(std::string_view disasm_text,
                                                              std::string_view source_name,
                                                              const RuleRegistry &rules,
                                                              std::string_view hot_filter,
                                                              uint32_t max_icache_bytes) {
        CodegenAnalysisResult result;
        result.tool_available = true;
        result.tool_used = "disassembly";

        struct ActiveFunc {
            CodegenFunctionStats stats;
            bool has_ret{false};
            bool included{true};
            uint64_t first_jcc_addr{0};
            uint32_t unpaired_ldp_stp_pairs{0};
            uint32_t arm64_mem_ops{0};
            Arm64MemOp prev_mem{};
        };

        ActiveFunc current;
        bool in_func = false;

        const bool jcc_active =
            rules.isRuleActiveForTargets("x86/jcc-32b-boundary", TargetDomain::Cpu, "x86-microarch");
        const bool win64_xmm_active =
            rules.isRuleActiveForTargets("abi/win64-xmm-callee-save-spill-asm", TargetDomain::Cpu, "win64");
        const bool vzeroupper_active =
            rules.isRuleActiveForTargets("x86/vzeroupper-missing-asm", TargetDomain::Cpu, "x86-microarch");
        const bool llsc_active =
            rules.isRuleActiveForTargets("arm64/llsc-atomic-asm", TargetDomain::Cpu, "arm64-microarch");
        const bool ldp_stp_active =
            rules.isRuleActiveForTargets("arm64/ldp-stp-unaligned-asm", TargetDomain::Cpu, "arm64-microarch");
        const bool icache_active =
            rules.isRuleActiveForTargets("cache/icache-bloat-asm", TargetDomain::Cpu, "*");

        const uint32_t icache_threshold =
            (max_icache_bytes == 4096 && rules.config().thresholds.max_stack_alloca_bytes > 0)
                ? rules.config().thresholds.max_stack_alloca_bytes
                : max_icache_bytes;

        auto finalizeFunction = [&](ActiveFunc &fn) {
            if (!fn.included || fn.stats.name.empty()) {
                return;
            }
            const std::string file_str(source_name);

            const bool is_excluded_sym =
                hot_filter.empty() &&
                (rules.isSystemFunction(fn.stats.name, fn.stats.name) ||
                 rules.config().isSymbolExcluded(fn.stats.name));

            if (is_excluded_sym) {
                result.functions.push_back(std::move(fn.stats));
                return;
            }

            const bool is_cold_clone = fn.stats.name.find(".cold") != std::string::npos;
            const bool is_hot_fn =
                (!hot_filter.empty() && fn.stats.name.find(hot_filter) != std::string::npos) ||
                rules.isHotFunction(fn.stats.name);

            if (jcc_active && !is_cold_clone && fn.stats.jcc_boundary_hits > 0) {
                PerfFinding f;
                f.category = PerfCategory::BranchMispredict;
                f.severity = toPerfSeverity(
                    rules.effectiveSeverity("x86/jcc-32b-boundary", is_hot_fn ? "medium" : "low"));
                f.rule_id = "x86/jcc-32b-boundary";
                f.title = "x86 conditional jump crosses or ends on a 32-byte boundary";
                f.function_or_type = fn.stats.name;
                f.file = file_str;
                f.impact_score = std::min<uint32_t>(85, 35 + fn.stats.jcc_boundary_hits * 10);
                f.detail = "Detected " + std::to_string(fn.stats.jcc_boundary_hits) +
                           " conditional jump(s) crossing/ending on a 32B boundary (first at " +
                           formatHex(fn.first_jcc_addr) + ").";
                f.recommendation =
                    "Align hot loops or compile with -mbranches-within-32B-boundaries to avoid Intel JCC erratum stalls.";
                result.findings.push_back(std::move(f));
            }

            if (win64_xmm_active && fn.stats.xmm_callee_spills > 0) {
                PerfFinding f;
                f.category = PerfCategory::L1L3Locality;
                f.severity = toPerfSeverity(rules.effectiveSeverity("abi/win64-xmm-callee-save-spill-asm", "low"));
                f.rule_id = "abi/win64-xmm-callee-save-spill-asm";
                f.title = "Win64 callee-saved XMM register spill to stack";
                f.function_or_type = fn.stats.name;
                f.file = file_str;
                f.impact_score = std::min<uint32_t>(65, 20 + fn.stats.xmm_callee_spills * 5);
                f.detail = "Detected " + std::to_string(fn.stats.xmm_callee_spills) +
                           " movaps/vmovaps/movdqa/vmovdqa spill(s) of xmm6..xmm15 to [rsp+...].";
                f.recommendation =
                    "Keep hot leaf functions within volatile xmm0..xmm5 or reduce vector live ranges to avoid Win64 prologue/epilogue spills.";
                result.findings.push_back(std::move(f));
            }

            if (vzeroupper_active && fn.stats.uses_ymm_zmm && fn.has_ret && !fn.stats.has_vzeroupper) {
                PerfFinding f;
                f.category = PerfCategory::L1L3Locality;
                f.severity = toPerfSeverity(rules.effectiveSeverity("x86/vzeroupper-missing-asm", "medium"));
                f.rule_id = "x86/vzeroupper-missing-asm";
                f.title = "Missing vzeroupper before return in AVX/AVX-512 function";
                f.function_or_type = fn.stats.name;
                f.file = file_str;
                f.impact_score = 45;
                f.detail = "Function uses 256/512-bit vector registers (ymm/zmm) and returns without executing vzeroupper.";
                f.recommendation =
                    "Emit vzeroupper before returning to legacy SSE callers to prevent AVX-SSE transition penalties.";
                result.findings.push_back(std::move(f));
            }

            if (llsc_active && fn.stats.llsc_ops > 0) {
                PerfFinding f;
                f.category = PerfCategory::BranchMispredict;
                f.severity = toPerfSeverity(rules.effectiveSeverity("arm64/llsc-atomic-asm", "medium"));
                f.rule_id = "arm64/llsc-atomic-asm";
                f.title = "ARM64 LL/SC atomic loop emitted instead of LSE";
                f.function_or_type = fn.stats.name;
                f.file = file_str;
                f.impact_score = std::min<uint32_t>(80, 35 + fn.stats.llsc_ops * 8);
                f.detail = "Detected " + std::to_string(fn.stats.llsc_ops) +
                           " LL/SC instruction(s) (ldxr/stxr/ldaxr/stlxr).";
                f.recommendation =
                    "Enable ARMv8.1-A LSE atomics (-march=armv8.1-a or -moutline-atomics) to use ldadd/cas/swp.";
                result.findings.push_back(std::move(f));
            }

            if (ldp_stp_active && fn.unpaired_ldp_stp_pairs >= 2 &&
                fn.arm64_mem_ops > 0 &&
                static_cast<double>(fn.unpaired_ldp_stp_pairs * 2) / static_cast<double>(fn.arm64_mem_ops) >= 0.4) {
                PerfFinding f;
                f.category = PerfCategory::L1L3Locality;
                f.severity = toPerfSeverity(rules.effectiveSeverity("arm64/ldp-stp-unaligned-asm", "low"));
                f.rule_id = "arm64/ldp-stp-unaligned-asm";
                f.title = "ARM64 adjacent ldr/str instructions could be paired as ldp/stp";
                f.function_or_type = fn.stats.name;
                f.file = file_str;
                f.impact_score = std::min<uint32_t>(60, 20 + fn.unpaired_ldp_stp_pairs * 5);
                f.detail = "Detected " + std::to_string(fn.unpaired_ldp_stp_pairs) +
                           " back-to-back adjacent ldr/str pair(s) out of " +
                           std::to_string(fn.arm64_mem_ops) + " load/store instruction(s).";
                f.recommendation =
                    "Align/group adjacent fields or inspect codegen barriers so the backend can emit ldp/stp pairs.";
                result.findings.push_back(std::move(f));
            }

            if (icache_active && icache_threshold > 0 && fn.stats.code_bytes > icache_threshold) {
                PerfFinding f;
                f.category = PerfCategory::L1L3Locality;
                f.severity = toPerfSeverity(rules.effectiveSeverity("cache/icache-bloat-asm", "medium"));
                f.rule_id = "cache/icache-bloat-asm";
                f.title = "Function machine code size exceeds I-cache threshold";
                f.function_or_type = fn.stats.name;
                f.file = file_str;
                f.impact_score = std::min<uint32_t>(
                    90, 40 + static_cast<uint32_t>(fn.stats.code_bytes / std::max<uint32_t>(1, icache_threshold) * 15));
                f.detail = "Function emits " + std::to_string(fn.stats.code_bytes) +
                           " bytes of machine code (threshold: " + std::to_string(icache_threshold) + " bytes).";
                f.recommendation =
                    "Outline cold paths or tune inlining/unrolling thresholds to keep hot loops within L1 I-cache.";
                result.findings.push_back(std::move(f));
            }

            result.functions.push_back(std::move(fn.stats));
        };

        size_t line_start = 0;
        while (line_start < disasm_text.size()) {
            const size_t nl = disasm_text.find('\n', line_start);
            std::string_view line = nl == std::string_view::npos
                                        ? disasm_text.substr(line_start)
                                        : disasm_text.substr(line_start, nl - line_start);
            if (!line.empty() && line.back() == '\r') {
                line.remove_suffix(1);
            }
            line_start = nl == std::string_view::npos ? disasm_text.size() : nl + 1;

            uint64_t hdr_addr = 0;
            std::string hdr_name;
            if (parseFunctionHeader(line, hdr_addr, hdr_name)) {
                if (in_func) {
                    finalizeFunction(current);
                }
                current = ActiveFunc{};
                current.stats.name = std::move(hdr_name);
                current.stats.start_addr = hdr_addr;
                current.included = hot_filter.empty() || current.stats.name.find(hot_filter) != std::string::npos;
                in_func = true;
                continue;
            }

            if (!in_func || !current.included) {
                continue;
            }

            ParsedInsn insn;
            if (!parseInsnLine(line, insn)) {
                continue;
            }

            current.stats.code_bytes += insn.byte_size;
            if (insn.mnemonic.empty()) {
                // Continuation encoding bytes for the previous instruction.
                continue;
            }
            current.stats.insn_count += 1;

            if (isConditionalJump(insn.mnemonic)) {
                if ((insn.addr & 31ULL) + insn.byte_size >= 32ULL) {
                    if (current.stats.jcc_boundary_hits == 0) {
                        current.first_jcc_addr = insn.addr;
                    }
                    current.stats.jcc_boundary_hits += 1;
                }
            }

            if (isXmmCalleeSaveSpill(insn.mnemonic, insn.operands)) {
                current.stats.xmm_callee_spills += 1;
            }

            if (insn.mnemonic == "vzeroupper") {
                current.stats.has_vzeroupper = true;
            }
            if (usesYmmOrZmm(insn.operands)) {
                current.stats.uses_ymm_zmm = true;
            }
            if (insn.mnemonic == "ret" || insn.mnemonic == "retq") {
                current.has_ret = true;
            }

            if (isLlscInsn(insn.mnemonic)) {
                current.stats.llsc_ops += 1;
            }

            Arm64MemOp mem;
            if (parseArm64MemOp(insn.mnemonic, insn.operands, mem)) {
                current.arm64_mem_ops += 1;
                if (current.prev_mem.valid &&
                    current.prev_mem.is_store == mem.is_store &&
                    current.prev_mem.reg_bytes == mem.reg_bytes &&
                    current.prev_mem.base_reg == mem.base_reg) {
                    const int64_t diff = mem.offset >= current.prev_mem.offset
                                             ? (mem.offset - current.prev_mem.offset)
                                             : (current.prev_mem.offset - mem.offset);
                    if (diff == static_cast<int64_t>(mem.reg_bytes)) {
                        current.unpaired_ldp_stp_pairs += 1;
                        current.prev_mem.valid = false;
                        continue;
                    }
                }
                current.prev_mem = std::move(mem);
            } else {
                current.prev_mem.valid = false;
            }
        }

        if (in_func) {
            finalizeFunction(current);
        }

        return result;
    }

    CodegenAnalysisResult CodegenAnalyzer::analyzeX86Bytes(const uint8_t *data, size_t size,
                                                           uint64_t base_addr,
                                                           std::string_view source_name,
                                                           const RuleRegistry &rules,
                                                           uint32_t max_icache_bytes) {
        CodegenAnalysisResult result;
#if defined(TRACEQL_HAS_ZYDIS) && TRACEQL_HAS_ZYDIS
        result.tool_available = true;
        result.tool_used = "zydis";
        if (!data || size == 0) {
            return result;
        }

        ZydisDecoder decoder;
        if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64))) {
            result.tool_available = false;
            result.notes = "Failed to initialize Zydis 64-bit decoder.";
            return result;
        }

        CodegenFunctionStats stats;
        stats.name.assign(source_name);
        stats.start_addr = base_addr;

        bool has_ret = false;
        uint64_t first_jcc_addr = 0;

        size_t offset = 0;
        while (offset < size) {
            ZydisDecodedInstruction insn;
            ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
            const ZyanStatus status =
                ZydisDecoderDecodeFull(&decoder, data + offset, size - offset, &insn, operands);
            if (!ZYAN_SUCCESS(status)) {
                ++offset;
                continue;
            }

            const uint64_t addr = base_addr + offset;
            stats.code_bytes += insn.length;
            stats.insn_count += 1;

            const char *mn_cstr = ZydisMnemonicGetString(insn.mnemonic);
            const std::string mn = mn_cstr ? toLowerCopy(mn_cstr) : std::string{};

            if (isConditionalJump(mn) && ((addr & 31ULL) + insn.length >= 32ULL)) {
                if (stats.jcc_boundary_hits == 0) {
                    first_jcc_addr = addr;
                }
                stats.jcc_boundary_hits += 1;
            }

            bool touches_rsp = false;
            bool touches_xmm_callee = false;
            for (ZyanU8 i = 0; i < insn.operand_count_visible; ++i) {
                const ZydisDecodedOperand &op = operands[i];
                if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.base == ZYDIS_REGISTER_RSP) {
                    touches_rsp = true;
                } else if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    const ZydisRegister reg = op.reg.value;
                    if (reg >= ZYDIS_REGISTER_XMM6 && reg <= ZYDIS_REGISTER_XMM15) {
                        touches_xmm_callee = true;
                    }
                    if ((reg >= ZYDIS_REGISTER_YMM0 && reg <= ZYDIS_REGISTER_YMM31) ||
                        (reg >= ZYDIS_REGISTER_ZMM0 && reg <= ZYDIS_REGISTER_ZMM31)) {
                        stats.uses_ymm_zmm = true;
                    }
                }
            }

            if (touches_rsp && touches_xmm_callee &&
                (mn == "movaps" || mn == "vmovaps" || mn == "movdqa" || mn == "vmovdqa")) {
                stats.xmm_callee_spills += 1;
            }

            if (insn.mnemonic == ZYDIS_MNEMONIC_VZEROUPPER) {
                stats.has_vzeroupper = true;
            }
            if (insn.mnemonic == ZYDIS_MNEMONIC_RET) {
                has_ret = true;
            }

            offset += insn.length;
        }

        const std::string file_str(source_name);
        const bool is_excluded_sym =
            rules.isSystemFunction(stats.name, stats.name) ||
            rules.config().isSymbolExcluded(stats.name);
        if (is_excluded_sym) {
            result.functions.push_back(std::move(stats));
            return result;
        }
        const bool is_cold_clone = stats.name.find(".cold") != std::string::npos;
        const bool is_hot_fn = rules.isHotFunction(stats.name);
        if (!is_cold_clone &&
            rules.isRuleActiveForTargets("x86/jcc-32b-boundary", TargetDomain::Cpu, "x86-microarch") &&
            stats.jcc_boundary_hits > 0) {
            PerfFinding f;
            f.category = PerfCategory::BranchMispredict;
            f.severity = toPerfSeverity(
                rules.effectiveSeverity("x86/jcc-32b-boundary", is_hot_fn ? "medium" : "low"));
            f.rule_id = "x86/jcc-32b-boundary";
            f.title = "x86 conditional jump crosses or ends on a 32-byte boundary";
            f.function_or_type = stats.name;
            f.file = file_str;
            f.impact_score = std::min<uint32_t>(85, 35 + stats.jcc_boundary_hits * 10);
            f.detail = "Detected " + std::to_string(stats.jcc_boundary_hits) +
                       " conditional jump(s) crossing/ending on a 32B boundary (first at " +
                       formatHex(first_jcc_addr) + ").";
            f.recommendation =
                "Align hot loops or compile with -mbranches-within-32B-boundaries to avoid Intel JCC erratum stalls.";
            result.findings.push_back(std::move(f));
        }

        if (rules.isRuleActiveForTargets("abi/win64-xmm-callee-save-spill-asm", TargetDomain::Cpu, "win64") &&
            stats.xmm_callee_spills > 0) {
            PerfFinding f;
            f.category = PerfCategory::L1L3Locality;
            f.severity = toPerfSeverity(rules.effectiveSeverity("abi/win64-xmm-callee-save-spill-asm", "low"));
            f.rule_id = "abi/win64-xmm-callee-save-spill-asm";
            f.title = "Win64 callee-saved XMM register spill to stack";
            f.function_or_type = stats.name;
            f.file = file_str;
            f.impact_score = std::min<uint32_t>(65, 20 + stats.xmm_callee_spills * 5);
            f.detail = "Detected " + std::to_string(stats.xmm_callee_spills) +
                       " movaps/vmovaps/movdqa/vmovdqa spill(s) of xmm6..xmm15 to [rsp+...].";
            f.recommendation =
                "Keep hot leaf functions within volatile xmm0..xmm5 or reduce vector live ranges to avoid Win64 prologue/epilogue spills.";
            result.findings.push_back(std::move(f));
        }

        if (rules.isRuleActiveForTargets("x86/vzeroupper-missing-asm", TargetDomain::Cpu, "x86-microarch") &&
            stats.uses_ymm_zmm && has_ret && !stats.has_vzeroupper) {
            PerfFinding f;
            f.category = PerfCategory::L1L3Locality;
            f.severity = toPerfSeverity(rules.effectiveSeverity("x86/vzeroupper-missing-asm", "medium"));
            f.rule_id = "x86/vzeroupper-missing-asm";
            f.title = "Missing vzeroupper before return in AVX/AVX-512 function";
            f.function_or_type = stats.name;
            f.file = file_str;
            f.impact_score = 45;
            f.detail = "Function uses 256/512-bit vector registers (ymm/zmm) and returns without executing vzeroupper.";
            f.recommendation =
                "Emit vzeroupper before returning to legacy SSE callers to prevent AVX-SSE transition penalties.";
            result.findings.push_back(std::move(f));
        }

        if (rules.isRuleActiveForTargets("cache/icache-bloat-asm", TargetDomain::Cpu, "*") &&
            max_icache_bytes > 0 && stats.code_bytes > max_icache_bytes) {
            PerfFinding f;
            f.category = PerfCategory::L1L3Locality;
            f.severity = toPerfSeverity(rules.effectiveSeverity("cache/icache-bloat-asm", "medium"));
            f.rule_id = "cache/icache-bloat-asm";
            f.title = "Function machine code size exceeds I-cache threshold";
            f.function_or_type = stats.name;
            f.file = file_str;
            f.impact_score = std::min<uint32_t>(
                90, 40 + static_cast<uint32_t>(stats.code_bytes / std::max<uint32_t>(1, max_icache_bytes) * 15));
            f.detail = "Function emits " + std::to_string(stats.code_bytes) +
                       " bytes of machine code (threshold: " + std::to_string(max_icache_bytes) + " bytes).";
            f.recommendation =
                "Outline cold paths or tune inlining/unrolling thresholds to keep hot loops within L1 I-cache.";
            result.findings.push_back(std::move(f));
        }

        result.functions.push_back(std::move(stats));
#else
        (void)data;
        (void)size;
        (void)base_addr;
        (void)source_name;
        (void)rules;
        (void)max_icache_bytes;
        result.tool_available = false;
        result.notes = "Zydis not enabled (rebuild with -DTRACEQL_FETCH_CODEGEN_DEPS=ON)";
#endif
        return result;
    }

    CodegenAnalysisResult CodegenAnalyzer::analyzeArm64Bytes(const uint8_t *data, size_t size,
                                                             uint64_t base_addr,
                                                             std::string_view source_name,
                                                             const RuleRegistry &rules,
                                                             uint32_t max_icache_bytes) {
        CodegenAnalysisResult result;
#if defined(TRACEQL_HAS_CAPSTONE) && TRACEQL_HAS_CAPSTONE
        result.tool_available = true;
        result.tool_used = "capstone";
        if (!data || size == 0) {
            return result;
        }

        csh handle = 0;
        if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &handle) != CS_ERR_OK) {
            result.tool_available = false;
            result.notes = "Failed to initialize Capstone ARM64 decoder.";
            return result;
        }

        CodegenFunctionStats stats;
        stats.name.assign(source_name);
        stats.start_addr = base_addr;

        cs_insn *insns = nullptr;
        const size_t count = cs_disasm(handle, data, size, base_addr, 0, &insns);
        for (size_t i = 0; i < count; ++i) {
            stats.code_bytes += insns[i].size;
            stats.insn_count += 1;
            const std::string mn = toLowerCopy(insns[i].mnemonic);
            if (isLlscInsn(mn)) {
                stats.llsc_ops += 1;
            }
        }
        if (insns) {
            cs_free(insns, count);
        }
        cs_close(&handle);

        const std::string file_str(source_name);
        if (rules.isRuleActiveForTargets("arm64/llsc-atomic-asm", TargetDomain::Cpu, "arm64-microarch") &&
            stats.llsc_ops > 0) {
            PerfFinding f;
            f.category = PerfCategory::BranchMispredict;
            f.severity = toPerfSeverity(rules.effectiveSeverity("arm64/llsc-atomic-asm", "medium"));
            f.rule_id = "arm64/llsc-atomic-asm";
            f.title = "ARM64 LL/SC atomic loop emitted instead of LSE";
            f.function_or_type = stats.name;
            f.file = file_str;
            f.impact_score = std::min<uint32_t>(80, 35 + stats.llsc_ops * 8);
            f.detail = "Detected " + std::to_string(stats.llsc_ops) +
                       " LL/SC instruction(s) (ldxr/stxr/ldaxr/stlxr).";
            f.recommendation =
                "Enable ARMv8.1-A LSE atomics (-march=armv8.1-a or -moutline-atomics) to use ldadd/cas/swp.";
            result.findings.push_back(std::move(f));
        }

        if (rules.isRuleActiveForTargets("cache/icache-bloat-asm", TargetDomain::Cpu, "*") &&
            max_icache_bytes > 0 && stats.code_bytes > max_icache_bytes) {
            PerfFinding f;
            f.category = PerfCategory::L1L3Locality;
            f.severity = toPerfSeverity(rules.effectiveSeverity("cache/icache-bloat-asm", "medium"));
            f.rule_id = "cache/icache-bloat-asm";
            f.title = "Function machine code size exceeds I-cache threshold";
            f.function_or_type = stats.name;
            f.file = file_str;
            f.impact_score = std::min<uint32_t>(
                90, 40 + static_cast<uint32_t>(stats.code_bytes / std::max<uint32_t>(1, max_icache_bytes) * 15));
            f.detail = "Function emits " + std::to_string(stats.code_bytes) +
                       " bytes of machine code (threshold: " + std::to_string(max_icache_bytes) + " bytes).";
            f.recommendation =
                "Outline cold paths or tune inlining/unrolling thresholds to keep hot loops within L1 I-cache.";
            result.findings.push_back(std::move(f));
        }

        result.functions.push_back(std::move(stats));
#else
        (void)data;
        (void)size;
        (void)base_addr;
        (void)source_name;
        (void)rules;
        (void)max_icache_bytes;
        result.tool_available = false;
        result.notes = "Capstone not enabled (rebuild with -DTRACEQL_FETCH_CODEGEN_DEPS=ON)";
#endif
        return result;
    }

} // namespace traceql
