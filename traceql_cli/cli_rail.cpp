#include "traceql_cli/cli_rail.h"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <iomanip>
#include <sstream>
#include <unistd.h>

namespace traceql {

    bool useCompactAnsiColors() noexcept {
        if (const char *no_color = std::getenv("NO_COLOR"); no_color != nullptr && no_color[0] != '\0') {
            return false;
        }
        return isatty(STDOUT_FILENO) != 0;
    }

    std::string renderRailBar(uint32_t score, bool ansi, size_t width) {
        const uint32_t clamped = std::min<uint32_t>(100U, score);
        const size_t filled =
            static_cast<size_t>(std::lround((static_cast<double>(clamped) / 100.0) * static_cast<double>(width)));
        std::string bar;
        bar.reserve(width + 16);
        bar.push_back('[');
        if (ansi) {
            bar += (clamped >= 85U) ? "\033[32m" : (clamped >= 60U ? "\033[33m" : "\033[31m");
        }
        for (size_t i = 0; i < width; ++i) {
            bar.push_back((i < filled) ? '#' : '.');
        }
        if (ansi) {
            bar += "\033[0m";
        }
        bar.push_back(']');
        return bar;
    }

    uint32_t computeWeightedDensityScore(const std::vector<PerfFinding> &findings, size_t scope_units,
                                         const ScoringConfig &sc) {
        if (findings.empty()) {
            return 100U;
        }
        double weighted_sum = 0.0;
        for (const auto &f : findings) {
            switch (f.severity) {
            case PerfSeverity::Critical:
                weighted_sum += sc.weight_critical;
                break;
            case PerfSeverity::High:
                weighted_sum += sc.weight_high;
                break;
            case PerfSeverity::Medium:
                weighted_sum += sc.weight_medium;
                break;
            case PerfSeverity::Low:
                weighted_sum += sc.weight_low;
                break;
            case PerfSeverity::Info:
                weighted_sum += sc.weight_info;
                break;
            }
        }
        const double weighted_density = weighted_sum / std::max(1.0, static_cast<double>(scope_units));
        return static_cast<uint32_t>(
            std::clamp<int>(static_cast<int>(std::lround(100.0 * std::exp(-sc.decay_factor * weighted_density))), 0,
                            100));
    }

    std::string formatRailRow(std::string_view label, uint32_t score, std::string_view status, std::string_view detail,
                              bool ansi, bool is_done) {
        std::ostringstream out;
        out << (is_done ? "\xe2\x94\x94\xe2\x94\x80 " : "\xe2\x94\x9c\xe2\x94\x80 ") << std::left << std::setw(8)
            << label << " " << std::right << std::setw(3) << score << "% " << renderRailBar(score, ansi, 10) << "  "
            << std::left << std::setw(7) << status;
        if (!detail.empty()) {
            out << "  " << detail;
        }
        out << "\n";
        return out.str();
    }

    RailStep makeFindingsRailStep(std::string label, const std::vector<PerfFinding> &findings, size_t scope_units,
                                  const ScoringConfig &sc, std::string_view clean_detail,
                                  std::string_view extra_suffix) {
        RailStep step;
        step.label = std::move(label);
        step.score = computeWeightedDensityScore(findings, scope_units, sc);
        if (findings.empty()) {
            step.status = "ok";
            step.detail = std::string(clean_detail) + std::string(extra_suffix);
            return step;
        }

        size_t err_count = 0;
        size_t warn_count = 0;
        size_t info_count = 0;
        const PerfFinding *top = nullptr;
        for (const auto &f : findings) {
            if (f.severity == PerfSeverity::Critical || f.severity == PerfSeverity::High) {
                ++err_count;
            } else if (f.severity == PerfSeverity::Medium) {
                ++warn_count;
            } else {
                ++info_count;
            }
            if (top == nullptr || static_cast<int>(f.severity) > static_cast<int>(top->severity) ||
                (f.severity == top->severity && f.impact_score > top->impact_score)) {
                top = &f;
            }
        }
        if (err_count > 0) {
            step.status = std::to_string(err_count) + " err";
        } else if (warn_count > 0) {
            step.status = std::to_string(warn_count) + " warn";
        } else {
            step.status = std::to_string(info_count) + " info";
        }

        std::ostringstream det;
        if (top != nullptr) {
            if (!top->file.empty()) {
                det << std::filesystem::path(top->file).filename().string();
                if (top->line > 0) {
                    det << ":" << top->line;
                }
                det << "  ";
            }
            det << top->rule_id;
        }
        det << extra_suffix;
        step.detail = det.str();
        return step;
    }

} // namespace traceql
