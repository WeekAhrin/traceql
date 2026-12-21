#include "traceql_plugin/ast_diag_policy.h"

#include <cctype>
#include <string>

namespace traceql {

    namespace {

        [[nodiscard]] std::string toLowerCopy(std::string_view s) {
            std::string out;
            out.reserve(s.size());
            for (const unsigned char ch : s) {
                out.push_back(static_cast<char>(std::tolower(ch)));
            }
            return out;
        }

        [[nodiscard]] bool parseLevel(std::string_view raw, AstDiagLevel &out) noexcept {
            const std::string low = toLowerCopy(raw);
            if (low == "off" || low == "none" || low == "ignore") {
                out = AstDiagLevel::Off;
                return true;
            }
            if (low == "note" || low == "info") {
                out = AstDiagLevel::Note;
                return true;
            }
            if (low == "warn" || low == "warning" || low == "low" || low == "medium" || low == "high") {
                out = AstDiagLevel::Warning;
                return true;
            }
            if (low == "error" || low == "critical") {
                out = AstDiagLevel::Error;
                return true;
            }
            return false;
        }

        void setChannel(AstDiagPolicy &policy, std::string_view rule, AstDiagLevel level) noexcept {
            const std::string low = toLowerCopy(rule);
            if (low == "deps/*" || low == "deps") {
                policy.external_deps = level;
                policy.header_inline = level;
                policy.cpp_abi = level;
            } else if (low == "deps/external" || low == "deps/external-runtime-dep") {
                policy.external_deps = level;
            } else if (low == "deps/header-inline") {
                policy.header_inline = level;
            } else if (low == "deps/cpp-abi") {
                policy.cpp_abi = level;
            }
        }

    } // namespace

    void AstDiagPolicy::applyConfig(const TraceqlConfig &config) {
        if (config.warnings_as_errors) {
            if (external_deps == AstDiagLevel::Warning) {
                external_deps = AstDiagLevel::Error;
            }
            if (cpp_abi == AstDiagLevel::Warning) {
                cpp_abi = AstDiagLevel::Error;
            }
        }
        for (const auto &[rule, sev] : config.rule_severities) {
            AstDiagLevel level{};
            if (parseLevel(sev, level)) {
                setChannel(*this, rule, level);
            }
        }
        for (const std::string &err_rule : config.error_rules) {
            setChannel(*this, err_rule, AstDiagLevel::Error);
        }
    }

    bool AstDiagPolicy::applyPluginFlag(std::string_view arg) {
        if (arg == "--Werror" || arg == "-Werror") {
            if (external_deps == AstDiagLevel::Warning) {
                external_deps = AstDiagLevel::Error;
            }
            if (cpp_abi == AstDiagLevel::Warning) {
                cpp_abi = AstDiagLevel::Error;
            }
            return true;
        }
        if (arg.rfind("--Werror=", 0) == 0) {
            setChannel(*this, arg.substr(9), AstDiagLevel::Error);
            return true;
        }
        if (arg.rfind("-Werror=", 0) == 0) {
            setChannel(*this, arg.substr(8), AstDiagLevel::Error);
            return true;
        }
        if (arg.rfind("--Wno-", 0) == 0) {
            setChannel(*this, arg.substr(6), AstDiagLevel::Off);
            return true;
        }
        if (arg.rfind("-Wno-", 0) == 0) {
            setChannel(*this, arg.substr(5), AstDiagLevel::Off);
            return true;
        }
        if (arg.rfind("--Wnote-", 0) == 0) {
            setChannel(*this, arg.substr(8), AstDiagLevel::Note);
            return true;
        }
        if (arg.rfind("--W", 0) == 0 && arg.size() > 3) {
            setChannel(*this, arg.substr(3), AstDiagLevel::Warning);
            return true;
        }
        return false;
    }

    unsigned AstDiagPolicy::diagIdForLevel(AstDiagLevel level) const noexcept {
        switch (level) {
            case AstDiagLevel::Note:
                return diag_note_id;
            case AstDiagLevel::Warning:
                return diag_warn_id;
            case AstDiagLevel::Error:
                return diag_error_id;
            case AstDiagLevel::Off:
            default:
                return 0;
        }
    }

    AstDiagLevel AstDiagPolicy::levelForExternal(std::string_view category,
                                                 std::string_view library) const noexcept {
        if (category == "C++ABI") {
            return cpp_abi;
        }
        if (library.rfind("header-inline", 0) == 0) {
            return header_inline;
        }
        return external_deps;
    }

} // namespace traceql
