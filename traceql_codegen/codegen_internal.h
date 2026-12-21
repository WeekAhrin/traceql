#pragma once

#include "traceql_codegen/codegen_analyzer.h"

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

namespace traceql::codegen_detail {

        struct ParsedInsn {
            uint64_t addr{0};
            uint32_t byte_size{0};
            std::string mnemonic;
            std::string operands;
        };

        struct Arm64MemOp {
            bool valid{false};
            bool is_store{false};
            uint32_t reg_bytes{0};
            std::string base_reg;
            int64_t offset{0};
        };

    [[nodiscard]] std::string toLowerCopy(std::string_view s);
    [[nodiscard]] std::string_view trimView(std::string_view s) noexcept;
    [[nodiscard]] bool isHexDigit(char c) noexcept;
    [[nodiscard]] bool isIdentChar(char c) noexcept;
    [[nodiscard]] bool parseHexU64(std::string_view s, uint64_t &out) noexcept;
    [[nodiscard]] PerfSeverity toPerfSeverity(std::string_view sev) noexcept;
    [[nodiscard]] std::string shellQuote(std::string_view arg);
    [[nodiscard]] bool isSafeToolName(std::string_view name) noexcept;
    [[nodiscard]] bool isExecutableFile(const std::filesystem::path &candidate) noexcept;
    [[nodiscard]] std::string captureCommand(const std::string &cmd);
    [[nodiscard]] bool parseFunctionHeader(std::string_view line, uint64_t &addr, std::string &name);
    [[nodiscard]] bool isTwoHexByte(std::string_view tok) noexcept;
    [[nodiscard]] bool isFourByteHexWord(std::string_view tok) noexcept;
    [[nodiscard]] bool parseInsnLine(std::string_view line, ParsedInsn &out);
    [[nodiscard]] bool isConditionalJump(std::string_view mn) noexcept;
    [[nodiscard]] bool isXmmCalleeSaveSpill(std::string_view mn, std::string_view ops) noexcept;
    [[nodiscard]] bool usesYmmOrZmm(std::string_view ops) noexcept;
    [[nodiscard]] bool isLlscInsn(std::string_view mn) noexcept;
    [[nodiscard]] bool parseArm64MemOp(std::string_view mn, std::string_view ops, Arm64MemOp &out);
    [[nodiscard]] std::string formatHex(uint64_t v);

} // namespace traceql::codegen_detail
