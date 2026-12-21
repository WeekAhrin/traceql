#pragma once

#include "traceql_artifact/artifact_pass_api.h"
#include "traceql_artifact/sdk/Analysis.h"

#include <cstdio>
#include <cstring>
#include <exception>
#include <string>
#include <string_view>

namespace traceql::artifact {

    /// @brief Metadata describing an `ArtifactPass` plugin.
    struct PassInfo {
        std::string_view name;
        std::string_view description;
        std::string_view version{"1.0"};
    };

    /// @brief Base class for external C++20 post-link artifact passes (mirrors LLVM PassInfoMixin style).
    ///        Subclass, override `info()` and `run(PassContext&)`, then register with
    ///        `TRACEQL_REGISTER_ARTIFACT_PASS(YourPass)`.
    class ArtifactPass {
      public:
        virtual ~ArtifactPass() = default;
        [[nodiscard]] virtual PassInfo info() const noexcept {
            return {"custom-pass", "Custom post-link artifact pass", "1.0"};
        }
        [[nodiscard]] virtual PassResult run(PassContext &ctx) = 0;
    };

    namespace detail {

        inline void copyToBuf(char *dst, size_t dst_size, std::string_view src) noexcept {
            if (dst == nullptr || dst_size == 0) {
                return;
            }
            const size_t n = src.size() < (dst_size - 1) ? src.size() : (dst_size - 1);
            std::memcpy(dst, src.data(), n);
            dst[n] = '\0';
        }

        template <typename PassType>
        [[nodiscard]] inline int dispatchPass(const TraceqlArtifactPassRequest *req) {
            if (req == nullptr || req->api_version != TRACEQL_ARTIFACT_PASS_API_VERSION) {
                if (req != nullptr) {
                    copyToBuf(req->error_buf, req->error_buf_size, "unsupported TraceQL Artifact Pass API version");
                }
                return 2;
            }
            try {
                PassType pass;
                const std::string pass_name =
                    req->pass_name != nullptr ? std::string(req->pass_name) : std::string(pass.info().name);
                PassContext ctx(pass_name, req->artifact_path, req->context_json, req->options_json);
                const PassResult res = pass.run(ctx);
                if (!ctx.diagnostics().empty()) {
                    copyToBuf(req->findings_buf, req->findings_buf_size, ctx.diagnostics().toJsonString());
                }
                if (!res.summary.empty()) {
                    copyToBuf(req->error_buf, req->error_buf_size, res.summary);
                }
                return res.exit_code;
            } catch (const std::exception &e) {
                copyToBuf(req->error_buf, req->error_buf_size, std::string("exception: ") + e.what());
                return 1;
            }
        }

    } // namespace detail

} // namespace traceql::artifact

/// @brief Registers a `traceql::artifact::ArtifactPass` subclass as the dynamic plugin entrypoint.
#define TRACEQL_REGISTER_ARTIFACT_PASS(PassClass)                                                                      \
    extern "C" TRACEQL_ARTIFACT_EXPORT int traceql_artifact_pass_run(const TraceqlArtifactPassRequest *req) {          \
        return ::traceql::artifact::detail::dispatchPass<PassClass>(req);                                              \
    }
