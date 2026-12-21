#pragma once

#include "traceql_artifact/sdk/Artifact.h"
#include "traceql_artifact/sdk/Diagnostics.h"
#include "traceql_artifact/sdk/Options.h"

#include <nlohmann/json.hpp>
#include <string>

namespace traceql::artifact {

    /// @brief Return value from `ArtifactPass::run(PassContext&)`.
    struct PassResult {
        int exit_code{0};
        std::string summary{"ok"};

        [[nodiscard]] bool ok() const noexcept {
            return exit_code == 0;
        }
    };

    /// @brief Execution context passed to every `ArtifactPass` (analogous to `llvm::ModuleAnalysisManager`).
    class PassContext {
      public:
        PassContext(std::string pass_name, const char *artifact_path, const char *context_json,
                    const char *options_json)
            : pass_name_(std::move(pass_name)),
              diags_(artifact_path != nullptr ? std::string(artifact_path) : std::string{}) {
            if (context_json != nullptr && context_json[0] != '\0') {
                raw_ctx_ = nlohmann::json::parse(context_json, nullptr, false);
                if (!raw_ctx_.is_discarded() && raw_ctx_.is_object()) {
                    artifact_.loadFromJson(raw_ctx_, artifact_path != nullptr ? std::string(artifact_path) : std::string{});
                }
            }
            options_.loadFromJsonString(options_json);
            if (!artifact_.path().empty()) {
                diags_.setDefaultTarget(artifact_.path());
            }
        }

        [[nodiscard]] const std::string &passName() const noexcept {
            return pass_name_;
        }
        [[nodiscard]] const Artifact &artifact() const noexcept {
            return artifact_;
        }
        [[nodiscard]] const PassOptions &options() const noexcept {
            return options_;
        }
        [[nodiscard]] DiagnosticEngine &diagnostics() noexcept {
            return diags_;
        }
        [[nodiscard]] const DiagnosticEngine &diagnostics() const noexcept {
            return diags_;
        }
        [[nodiscard]] const nlohmann::json &rawContext() const noexcept {
            return raw_ctx_;
        }

        [[nodiscard]] PassResult ok(std::string summary = "ok") const {
            return PassResult{diags_.hasErrors() ? 1 : 0, std::move(summary)};
        }

        [[nodiscard]] PassResult fail(std::string summary, int exit_code = 1) const {
            return PassResult{exit_code == 0 ? 1 : exit_code, std::move(summary)};
        }

      private:
        std::string pass_name_;
        Artifact artifact_;
        PassOptions options_;
        DiagnosticEngine diags_;
        nlohmann::json raw_ctx_ = nlohmann::json::object();
    };

} // namespace traceql::artifact
