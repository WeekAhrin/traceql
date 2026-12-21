#pragma once

#include "traceql_analysis/perf_analyzer.h"
#include "traceql_base/rule_registry.h"

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace traceql {

    /// @brief Per-function machine-code metrics collected from disassembly output.
    struct CodegenFunctionStats {
        std::string name;
        uint64_t start_addr{0};
        uint64_t code_bytes{0};
        uint32_t insn_count{0};
        uint32_t jcc_boundary_hits{0};
        uint32_t xmm_callee_spills{0};
        uint32_t llsc_ops{0};
        bool uses_ymm_zmm{false};
        bool has_vzeroupper{false};
    };

    /// @brief Result of post-codegen machine-code analysis.
    struct CodegenAnalysisResult {
        bool tool_available{false};
        std::string tool_used;
        std::vector<CodegenFunctionStats> functions;
        std::vector<PerfFinding> findings;
        std::string notes;
    };

    /// @brief Post-codegen machine-code analyzer backed by llvm-objdump / objdump (and optional llvm-mca).
    class CodegenAnalyzer {
      public:
        /// @brief Checks whether a CLI tool (e.g. "llvm-objdump", "objdump", "llvm-mca") is executable on PATH.
        [[nodiscard]] static bool isToolAvailable(std::string_view tool_name) noexcept;

        /// @brief Disassembles `binary_path` with llvm-objdump or objdump and analyzes machine-code patterns.
        [[nodiscard]] static CodegenAnalysisResult analyzeBinary(const std::filesystem::path &binary_path,
                                                                 const RuleRegistry &rules,
                                                                 std::string_view hot_filter = {},
                                                                 uint32_t max_icache_bytes = 4096);

        /// @brief Parses raw llvm-objdump / objdump disassembly text and detects microarchitectural/ABI issues.
        [[nodiscard]] static CodegenAnalysisResult analyzeDisassembly(std::string_view disasm_text,
                                                                      std::string_view source_name,
                                                                      const RuleRegistry &rules,
                                                                      std::string_view hot_filter = {},
                                                                      uint32_t max_icache_bytes = 4096);

        /// @brief Runs llvm-mca on a raw assembly snippet when llvm-mca is available on PATH.
        /// @return Captured llvm-mca stdout summary, or empty string if unavailable or failed.
        [[nodiscard]] static std::string runMcaOnSnippet(std::string_view asm_snippet,
                                                         std::string_view mcpu = {});

        /// @brief Decodes raw x86-64 machine-code bytes via Zydis when TRACEQL_HAS_ZYDIS is enabled.
        [[nodiscard]] static CodegenAnalysisResult analyzeX86Bytes(const uint8_t *data, size_t size,
                                                                   uint64_t base_addr,
                                                                   std::string_view source_name,
                                                                   const RuleRegistry &rules,
                                                                   uint32_t max_icache_bytes = 4096);

        /// @brief Decodes raw ARM64 machine-code bytes via Capstone when TRACEQL_HAS_CAPSTONE is enabled.
        [[nodiscard]] static CodegenAnalysisResult analyzeArm64Bytes(const uint8_t *data, size_t size,
                                                                     uint64_t base_addr,
                                                                     std::string_view source_name,
                                                                     const RuleRegistry &rules,
                                                                     uint32_t max_icache_bytes = 4096);
    };

} // namespace traceql
