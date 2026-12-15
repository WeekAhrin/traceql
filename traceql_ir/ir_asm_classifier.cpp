#include "traceql_ir/ir_asm_classifier.h"

#if __has_include(<nlohmann/json.hpp>)
#include <nlohmann/json.hpp>
#define TRACEQL_IR_HAS_NLOHMANN_JSON 1
#else
#define TRACEQL_IR_HAS_NLOHMANN_JSON 0
#endif

#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace traceql {

    namespace {

        constexpr bool isIdentChar(unsigned char ch) noexcept {
            return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_';
        }

        constexpr bool isHexOrIdentChar(unsigned char ch) noexcept {
            return isIdentChar(ch);
        }

        constexpr bool isHorizontalSpace(unsigned char ch) noexcept {
            return ch == ' ' || ch == '\t';
        }

        /// @brief Strips C/C++ line comments (`//...`) and block comments (`/*...*/`) and lowercases ASCII.
        ///        Preserves `#` because ARM `svc #0` uses `#` for immediate operands.
        std::string normalizeAsmText(std::string_view asm_text) {
            std::string out;
            out.reserve(asm_text.size());

            size_t i = 0;
            const size_t n = asm_text.size();
            while (i < n) {
                if (i + 1 < n && asm_text[i] == '/' && asm_text[i + 1] == '/') {
                    i += 2;
                    while (i < n && asm_text[i] != '\n') {
                        ++i;
                    }
                    out.push_back(' ');
                    continue;
                }
                if (i + 1 < n && asm_text[i] == '/' && asm_text[i + 1] == '*') {
                    i += 2;
                    while (i + 1 < n && !(asm_text[i] == '*' && asm_text[i + 1] == '/')) {
                        ++i;
                    }
                    if (i + 1 < n) {
                        i += 2;
                    } else {
                        i = n;
                    }
                    out.push_back(' ');
                    continue;
                }

                const unsigned char ch = static_cast<unsigned char>(asm_text[i]);
                out.push_back(static_cast<char>(std::tolower(ch)));
                ++i;
            }
            return out;
        }

        bool hasWordBoundaryBefore(std::string_view text, size_t pos) noexcept {
            if (pos == 0) {
                return true;
            }
            return !isIdentChar(static_cast<unsigned char>(text[pos - 1]));
        }

        bool hasWordBoundaryAfter(std::string_view text, size_t end_pos) noexcept {
            if (end_pos >= text.size()) {
                return true;
            }
            return !isIdentChar(static_cast<unsigned char>(text[end_pos]));
        }

        bool containsWholeWord(std::string_view text, std::string_view word) noexcept {
            size_t pos = 0;
            while ((pos = text.find(word, pos)) != std::string_view::npos) {
                const size_t end_pos = pos + word.size();
                if (hasWordBoundaryBefore(text, pos) && hasWordBoundaryAfter(text, end_pos)) {
                    return true;
                }
                pos += 1;
            }
            return false;
        }

        bool matchInt0x80(std::string_view text) noexcept {
            size_t pos = 0;
            while ((pos = text.find("int", pos)) != std::string_view::npos) {
                if (hasWordBoundaryBefore(text, pos)) {
                    size_t cur = pos + 3;
                    if (cur < text.size() && isHorizontalSpace(static_cast<unsigned char>(text[cur]))) {
                        while (cur < text.size() && isHorizontalSpace(static_cast<unsigned char>(text[cur]))) {
                            ++cur;
                        }
                        if (cur < text.size() && text[cur] == '$') {
                            ++cur;
                        }
                        if (cur + 4 <= text.size() && text.substr(cur, 4) == "0x80") {
                            if (cur + 4 >= text.size() ||
                                !isHexOrIdentChar(static_cast<unsigned char>(text[cur + 4]))) {
                                return true;
                            }
                        }
                    }
                }
                pos += 1;
            }
            return false;
        }

        bool matchSvc0(std::string_view text) noexcept {
            size_t pos = 0;
            while ((pos = text.find("svc", pos)) != std::string_view::npos) {
                if (hasWordBoundaryBefore(text, pos)) {
                    size_t cur = pos + 3;
                    if (cur < text.size() && isHorizontalSpace(static_cast<unsigned char>(text[cur]))) {
                        while (cur < text.size() && isHorizontalSpace(static_cast<unsigned char>(text[cur]))) {
                            ++cur;
                        }
                        if (cur < text.size() && text[cur] == '#') {
                            ++cur;
                        }
                        if (cur < text.size() && text[cur] == '0') {
                            if (cur + 1 >= text.size() ||
                                !isHexOrIdentChar(static_cast<unsigned char>(text[cur + 1]))) {
                                return true;
                            }
                        }
                    }
                }
                pos += 1;
            }
            return false;
        }

        struct AsmPatterns {
            std::vector<std::string> syscall_mnemonics;
            std::vector<std::string> anti_analysis_mnemonics;
        };

        std::string toLowerAscii(std::string_view s) {
            std::string out;
            out.reserve(s.size());
            for (const unsigned char ch : s) {
                out.push_back(static_cast<char>(std::tolower(ch)));
            }
            return out;
        }

        std::filesystem::path discoverAsmPatternsPath() {
            std::error_code ec;
            auto checkCandidate = [&](const std::filesystem::path &p) -> bool {
                return !p.empty() && std::filesystem::is_regular_file(p, ec);
            };

            if (const char *env_dir = std::getenv("TRACEQL_RULES_DIR"); env_dir != nullptr && *env_dir != '\0') {
                const std::filesystem::path p = std::filesystem::path(env_dir) / "asm_patterns.json";
                if (checkCandidate(p)) {
                    return p;
                }
            }

#if defined(__linux__)
            {
                const std::filesystem::path exe_path = std::filesystem::read_symlink("/proc/self/exe", ec);
                if (!ec && !exe_path.empty()) {
                    const std::filesystem::path p =
                        exe_path.parent_path() / ".." / "datasets" / "rules" / "asm_patterns.json";
                    if (checkCandidate(p)) {
                        return p;
                    }
                }
            }
#endif

            {
                const std::filesystem::path p = std::filesystem::path("..") / "datasets" / "rules" / "asm_patterns.json";
                if (checkCandidate(p)) {
                    return p;
                }
            }

            {
                const std::filesystem::path p = std::filesystem::path("datasets") / "rules" / "asm_patterns.json";
                if (checkCandidate(p)) {
                    return p;
                }
            }

#ifdef TRACEQL_DEFAULT_RULES_DIR
            {
                const std::filesystem::path p =
                    std::filesystem::path(TRACEQL_DEFAULT_RULES_DIR) / "asm_patterns.json";
                if (checkCandidate(p)) {
                    return p;
                }
            }
#endif

            return {};
        }

        AsmPatterns loadAsmPatterns() {
            AsmPatterns patterns;
            const std::filesystem::path path = discoverAsmPatternsPath();
            if (path.empty()) {
                return patterns;
            }
            std::ifstream in(path);
            if (!in.is_open()) {
                return patterns;
            }
#if TRACEQL_IR_HAS_NLOHMANN_JSON
            try {
                nlohmann::json root;
                in >> root;
                auto loadArray = [&](const char *key, std::vector<std::string> &dst) {
                    if (!root.contains(key) || !root[key].is_array()) {
                        return;
                    }
                    for (const auto &item : root[key]) {
                        if (item.is_string()) {
                            std::string val = toLowerAscii(item.get_ref<const std::string &>());
                            if (!val.empty()) {
                                dst.push_back(std::move(val));
                            }
                        }
                    }
                };
                loadArray("syscallMnemonics", patterns.syscall_mnemonics);
                loadArray("antiAnalysisMnemonics", patterns.anti_analysis_mnemonics);
            } catch (...) {
                return {};
            }
#else
            std::ostringstream ss;
            ss << in.rdbuf();
            const std::string content = ss.str();

            auto extractStringArray = [&](std::string_view key, std::vector<std::string> &dst) {
                const std::string quoted_key = "\"" + std::string(key) + "\"";
                size_t pos = content.find(quoted_key);
                while (pos != std::string::npos) {
                    size_t cur = pos + quoted_key.size();
                    while (cur < content.size() && std::isspace(static_cast<unsigned char>(content[cur]))) {
                        ++cur;
                    }
                    if (cur < content.size() && content[cur] == ':') {
                        ++cur;
                        while (cur < content.size() && std::isspace(static_cast<unsigned char>(content[cur]))) {
                            ++cur;
                        }
                        if (cur < content.size() && content[cur] == '[') {
                            ++cur;
                            while (cur < content.size()) {
                                while (cur < content.size() &&
                                       (std::isspace(static_cast<unsigned char>(content[cur])) || content[cur] == ',')) {
                                    ++cur;
                                }
                                if (cur >= content.size() || content[cur] == ']') {
                                    return;
                                }
                                if (content[cur] == '"') {
                                    ++cur;
                                    std::string val;
                                    while (cur < content.size() && content[cur] != '"') {
                                        if (content[cur] == '\\' && cur + 1 < content.size()) {
                                            ++cur;
                                        }
                                        val.push_back(
                                            static_cast<char>(std::tolower(static_cast<unsigned char>(content[cur]))));
                                        ++cur;
                                    }
                                    if (cur < content.size() && content[cur] == '"') {
                                        ++cur;
                                    }
                                    if (!val.empty()) {
                                        dst.push_back(std::move(val));
                                    }
                                } else {
                                    ++cur;
                                }
                            }
                            return;
                        }
                    }
                    pos = content.find(quoted_key, pos + quoted_key.size());
                }
            };

            extractStringArray("syscallMnemonics", patterns.syscall_mnemonics);
            extractStringArray("antiAnalysisMnemonics", patterns.anti_analysis_mnemonics);
#endif
            return patterns;
        }

        const AsmPatterns &getAsmPatterns() {
            static const AsmPatterns kPatterns = loadAsmPatterns();
            return kPatterns;
        }

    } // namespace

    IrAsmFinding classifyInlineAsm(std::string_view asm_text) {
        if (asm_text.empty()) {
            return {};
        }

        const AsmPatterns &patterns = getAsmPatterns();
        const std::string normalized = normalizeAsmText(asm_text);

        // 1. Direct syscalls (highest severity)
        for (const std::string &mnemonic : patterns.syscall_mnemonics) {
            if (containsWholeWord(normalized, mnemonic)) {
                return {true, mnemonic, "ProcessExecution", "ir-inline-asm-syscall", 85};
            }
        }
        if (matchInt0x80(normalized)) {
            return {true, "int_0x80", "ProcessExecution", "ir-inline-asm-syscall", 85};
        }
        if (matchSvc0(normalized)) {
            return {true, "svc_0", "ProcessExecution", "ir-inline-asm-syscall", 85};
        }

        // 2. Hardware / VM / timing anti-analysis
        for (const std::string &mnemonic : patterns.anti_analysis_mnemonics) {
            if (containsWholeWord(normalized, mnemonic)) {
                return {true, mnemonic, "AntiAnalysis", "ir-inline-asm-anti-analysis", 60};
            }
        }

        return {};
    }

    bool isUsefulRecoveredIrString(std::string_view text) noexcept {
        constexpr size_t kMinLen = 6;
        constexpr size_t kMaxLen = 512;
        if (text.size() < kMinLen || text.size() > kMaxLen) {
            return false;
        }

        if (text.starts_with("_ZTS") || text.starts_with("_ZTI") || text.starts_with("_ZTV") ||
            text.starts_with("_ZN") || text.starts_with("_ZZ")) {
            return false;
        }

        const char first = text[0];
        bool all_same = true;
        size_t alnum_count = 0;

        for (const char c : text) {
            const unsigned char uc = static_cast<unsigned char>(c);
            if (uc < 0x20 || uc > 0x7e) {
                return false;
            }
            if (c != first) {
                all_same = false;
            }
            if ((uc >= 'a' && uc <= 'z') || (uc >= 'A' && uc <= 'Z') || (uc >= '0' && uc <= '9')) {
                ++alnum_count;
            }
        }

        if (all_same || alnum_count < 3) {
            return false;
        }

        // Reject trivial printf-style format strings (e.g. "%s: %d (%p)").
        if (text.find('%') != std::string_view::npos) {
            size_t non_fmt_alnum = 0;
            for (size_t i = 0; i < text.size(); ++i) {
                if (text[i] == '%' && i + 1 < text.size()) {
                    size_t j = i + 1;
                    while (j < text.size() &&
                           (text[j] == '-' || text[j] == '+' || text[j] == ' ' || text[j] == '#' || text[j] == '0' ||
                            text[j] == '.' || text[j] == '*' || (text[j] >= '0' && text[j] <= '9'))) {
                        ++j;
                    }
                    while (j < text.size() && (text[j] == 'h' || text[j] == 'l' || text[j] == 'L' || text[j] == 'z' ||
                                               text[j] == 'j' || text[j] == 't')) {
                        ++j;
                    }
                    if (j < text.size() && std::isalpha(static_cast<unsigned char>(text[j]))) {
                        i = j;
                        continue;
                    }
                }
                const unsigned char uc = static_cast<unsigned char>(text[i]);
                if ((uc >= 'a' && uc <= 'z') || (uc >= 'A' && uc <= 'Z') || (uc >= '0' && uc <= '9')) {
                    ++non_fmt_alnum;
                }
            }
            if (non_fmt_alnum < 3) {
                return false;
            }
        }

        return true;
    }

    std::string sanitizeRecoveredIrBytes(std::string_view raw_bytes) {
        while (!raw_bytes.empty() && raw_bytes.back() == '\0') {
            raw_bytes.remove_suffix(1);
        }
        if (!isUsefulRecoveredIrString(raw_bytes)) {
            return {};
        }
        return std::string(raw_bytes);
    }

} // namespace traceql
