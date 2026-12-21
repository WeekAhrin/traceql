#pragma once

#include <cstdint>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

namespace llvm {
    class Module;
} // namespace llvm

namespace traceql::ir_internal {

    struct GlobalCtorFact {
        std::string tu;
        std::string ctor;
        uint32_t priority{65535};
        std::string file;
        uint32_t line{0};
        std::vector<std::string> defined_globals;
        std::vector<std::string> used_globals;
    };

    struct CrossTuLinkFacts {
        std::string tu;
        std::vector<GlobalCtorFact> global_ctors;
        std::vector<std::string> exported_symbols;
        std::vector<std::string> referenced_symbols;
    };

    /// @brief Collects `llvm.global_ctors` dependencies and cross-TU exported/referenced symbols.
    [[nodiscard]] CrossTuLinkFacts collectCrossTuLinkFacts(const llvm::Module &M);

    /// @brief Appends `global_ctors`, `exported_symbols`, and `referenced_symbols` into `doc`.
    void appendCrossTuLinkFactsJson(nlohmann::json &doc, const CrossTuLinkFacts &facts);

} // namespace traceql::ir_internal
