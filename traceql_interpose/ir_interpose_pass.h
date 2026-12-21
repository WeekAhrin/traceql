#pragma once

#include "traceql_interpose/interpose_config.h"

#include <cstddef>

namespace llvm {
    class Module;
}

namespace traceql {

    struct IrInterposeStats {
        size_t calls_rewritten{0};
        size_t direct_rewrites{0};
        size_t proxy_rewrites{0};
        size_t table_rewrites{0};
    };

    /// @brief Applies declarative `InterposeConfig::rewrites` to all matching `llvm::CallBase`
    ///        instructions in `M` (`Direct`, `Proxy`, and `Table` dispatch modes).
    IrInterposeStats applyIrInterposition(llvm::Module &M, const InterposeConfig &cfg);

} // namespace traceql
