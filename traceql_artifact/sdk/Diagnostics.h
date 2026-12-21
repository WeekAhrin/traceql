#pragma once

#include <cstdint>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <vector>

namespace traceql::artifact {

    /// @brief Severity level matching TraceQL rail/JSON/SARIF reports.
    enum class Severity : uint8_t {
        Info = 0,
        Low,
        Medium,
        High,
        Critical,
    };

    [[nodiscard]] inline std::string_view severityName(Severity s) noexcept {
        switch (s) {
        case Severity::Info:
            return "info";
        case Severity::Low:
            return "low";
        case Severity::Medium:
            return "medium";
        case Severity::High:
            return "high";
        case Severity::Critical:
            return "critical";
        }
        return "medium";
    }

    /// @brief Structured diagnostic finding emitted by an `ArtifactPass`.
    struct Finding {
        std::string category{"L1L3Locality"};
        Severity severity{Severity::Medium};
        std::string rule_id{"artifact/custom"};
        std::string title;
        std::string target;
        std::string detail;
        std::string recommendation;
        uint32_t impact_score{50u};

        [[nodiscard]] nlohmann::json toJson() const {
            return {
                {"category", category},
                {"severity", std::string(severityName(severity))},
                {"rule_id", rule_id},
                {"title", title.empty() ? rule_id : title},
                {"target", target},
                {"detail", detail},
                {"recommendation", recommendation},
                {"impact_score", impact_score},
            };
        }
    };

    /// @brief Collects structured diagnostics during a pass run (analogous to `clang::DiagnosticsEngine`).
    class DiagnosticEngine {
      public:
        explicit DiagnosticEngine(std::string default_target = {}) : default_target_(std::move(default_target)) {}

        void setDefaultTarget(std::string target) {
            default_target_ = std::move(target);
        }

        void emit(Finding f) {
            if (f.target.empty()) {
                f.target = default_target_;
            }
            if (f.title.empty()) {
                f.title = f.rule_id;
            }
            if (f.severity == Severity::High || f.severity == Severity::Critical) {
                has_errors_ = true;
            }
            findings_.push_back(std::move(f));
        }

        void info(std::string rule_id, std::string title, std::string detail = {}) {
            emit(Finding{
                .severity = Severity::Info,
                .rule_id = std::move(rule_id),
                .title = std::move(title),
                .detail = std::move(detail),
                .impact_score = 5u,
            });
        }

        void warn(std::string rule_id, std::string title, std::string detail = {}, std::string recommendation = {}) {
            emit(Finding{
                .severity = Severity::Medium,
                .rule_id = std::move(rule_id),
                .title = std::move(title),
                .detail = std::move(detail),
                .recommendation = std::move(recommendation),
                .impact_score = 45u,
            });
        }

        void error(std::string rule_id, std::string title, std::string detail = {}, std::string recommendation = {}) {
            emit(Finding{
                .severity = Severity::High,
                .rule_id = std::move(rule_id),
                .title = std::move(title),
                .detail = std::move(detail),
                .recommendation = std::move(recommendation),
                .impact_score = 80u,
            });
        }

        void critical(std::string rule_id, std::string title, std::string detail = {},
                      std::string recommendation = {}) {
            emit(Finding{
                .severity = Severity::Critical,
                .rule_id = std::move(rule_id),
                .title = std::move(title),
                .detail = std::move(detail),
                .recommendation = std::move(recommendation),
                .impact_score = 95u,
            });
        }

        bool require(bool condition, std::string rule_id, std::string title, std::string recommendation = {},
                     std::string detail = {}) {
            if (!condition) {
                error(std::move(rule_id), std::move(title), std::move(detail), std::move(recommendation));
            }
            return condition;
        }

        [[nodiscard]] bool hasErrors() const noexcept {
            return has_errors_;
        }
        [[nodiscard]] bool empty() const noexcept {
            return findings_.empty();
        }
        [[nodiscard]] const std::vector<Finding> &findings() const noexcept {
            return findings_;
        }

        [[nodiscard]] std::string toJsonString() const {
            nlohmann::json arr = nlohmann::json::array();
            for (const Finding &f : findings_) {
                arr.push_back(f.toJson());
            }
            return nlohmann::json{{"findings", std::move(arr)}}.dump();
        }

      private:
        std::string default_target_;
        std::vector<Finding> findings_;
        bool has_errors_{false};
    };

} // namespace traceql::artifact
