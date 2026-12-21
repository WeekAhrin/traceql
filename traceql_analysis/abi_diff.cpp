#include "traceql_analysis/abi_diff.h"

#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <unordered_map>

namespace traceql {

    bool writeAbiBaseline(const std::filesystem::path &path, const std::vector<StructLayoutMetric> &layouts) {
        std::error_code ec;
        if (path.has_parent_path()) {
            std::filesystem::create_directories(path.parent_path(), ec);
        }
        nlohmann::json arr = nlohmann::json::array();
        for (const StructLayoutMetric &s : layouts) {
            arr.push_back(s.toJson());
        }
        const nlohmann::json doc = {
            {"version", 1},
            {"structs", std::move(arr)},
        };
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) {
            return false;
        }
        out << doc.dump(2) << '\n';
        return out.good();
    }

    bool loadAbiBaseline(const std::filesystem::path &path, std::vector<StructLayoutMetric> &out_layouts) {
        out_layouts.clear();
        std::ifstream in(path, std::ios::binary);
        if (!in.is_open()) {
            return false;
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        const nlohmann::json doc = nlohmann::json::parse(ss.str(), nullptr, false);
        if (doc.is_discarded() || !doc.is_object()) {
            return false;
        }
        const char *key = doc.contains("structs")       ? "structs"
                          : doc.contains("worst_structs") ? "worst_structs"
                                                          : nullptr;
        if (key == nullptr || !doc[key].is_array()) {
            return false;
        }
        out_layouts.reserve(doc[key].size());
        for (const auto &item : doc[key]) {
            if (item.is_object()) {
                out_layouts.push_back(StructLayoutMetric::fromJson(item));
            }
        }
        return true;
    }

    std::vector<PerfFinding> checkAbiLayoutDrift(const std::vector<StructLayoutMetric> &baseline,
                                                 const std::vector<StructLayoutMetric> &current,
                                                 std::string_view baseline_label) {
        std::vector<PerfFinding> findings;
        std::unordered_map<std::string, const StructLayoutMetric *> base_map;
        base_map.reserve(baseline.size() * 2 + 1);
        for (const auto &s : baseline) {
            if (!s.name.empty()) {
                base_map.emplace(s.name, &s);
            }
        }

        for (const auto &cur : current) {
            auto it = base_map.find(cur.name);
            if (it == base_map.end()) {
                continue;
            }
            const StructLayoutMetric &prev = *it->second;
            const bool size_changed = (cur.size_bytes != prev.size_bytes);
            const bool align_changed = (cur.align_bytes != prev.align_bytes);
            const bool pad_changed = (cur.padding_bytes != prev.padding_bytes);
            const bool fields_changed = (cur.field_count != prev.field_count);
            if (!size_changed && !align_changed && !pad_changed && !fields_changed) {
                continue;
            }
            std::ostringstream detail;
            detail << "Struct '" << cur.name << "' layout changed vs " << baseline_label << ":";
            if (size_changed) {
                detail << " size " << prev.size_bytes << "B->" << cur.size_bytes << "B";
            }
            if (align_changed) {
                detail << " align " << prev.align_bytes << "B->" << cur.align_bytes << "B";
            }
            if (fields_changed) {
                detail << " fields " << prev.field_count << "->" << cur.field_count;
            }
            if (pad_changed) {
                detail << " padding " << prev.padding_bytes << "B->" << cur.padding_bytes << "B";
            }
            const bool is_marked_stable = (cur.abi_stable || prev.abi_stable);
            PerfFinding pf;
            pf.category = PerfCategory::CacheLineSplit;
            pf.severity = (size_changed || align_changed || is_marked_stable) ? PerfSeverity::Critical
                                                                              : PerfSeverity::Medium;
            pf.rule_id = is_marked_stable ? "abi/stable-layout-drift" : "abi/layout-drift";
            pf.title = is_marked_stable
                           ? "ABI-stable struct layout changed"
                           : ((size_changed || align_changed) ? "Breaking ABI struct layout change"
                                                              : "Struct padding/field layout changed");
            pf.function_or_type = cur.name;
            pf.file = cur.file;
            pf.line = cur.line;
            pf.impact_score = (size_changed || align_changed || is_marked_stable) ? 95u : 45u;
            pf.detail = detail.str();
            pf.recommendation =
                "Verify shared-library ABI compatibility, bump SONAME if breaking, or update the ABI baseline.";
            findings.push_back(std::move(pf));
        }
        return findings;
    }

} // namespace traceql
