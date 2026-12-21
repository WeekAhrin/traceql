#include "traceql_codegen/codegen_internal.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <sstream>
#include <string>
#include <string_view>
#if !defined(_WIN32)
#include <unistd.h>
#define TRACEQL_POPEN popen
#define TRACEQL_PCLOSE pclose
#else
#define TRACEQL_POPEN _popen
#define TRACEQL_PCLOSE _pclose
#endif

namespace traceql::codegen_detail {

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


} // namespace traceql::codegen_detail
