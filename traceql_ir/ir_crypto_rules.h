#pragma once

#include "traceql_ir/ir_internal.h"

namespace traceql::ir_internal {

    /// @brief Collects compile-time crypto/hash constant, table, inline-asm,
    ///        split-expression, ARX, and GF(2^8) behavioral findings in a module.
    void collectCryptoFindings(IrPassContext &ctx);

} // namespace traceql::ir_internal
