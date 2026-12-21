#include "traceql_patterns/behavior_rule_internal.h"

#include <algorithm>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>
#include <yaml-cpp/yaml.h>

namespace traceql {

    using namespace emitter_detail;

    std::string BehaviorRuleEmitter::toJsonRules(const std::vector<BehaviorFinding> &findings,
                                                 std::string_view target_os) {
        const std::string norm_os = normalizeOs(target_os);
        const std::string effective_os = (norm_os == "auto") ? "cross-platform" : norm_os;

        nlohmann::json findings_arr = nlohmann::json::array();
        for (const auto &f : findings) {
            const std::string &row_os = f.target_os.empty() ? effective_os : f.target_os;
            findings_arr.push_back({
                {"rule_id", f.rule_id},
                {"title", f.title},
                {"severity", f.severity},
                {"target_os", row_os},
                {"caller", f.caller},
                {"file", f.file},
                {"line", f.line},
                {"column", f.column},
                {"risk_score", f.risk_score},
                {"entropy", std::round(f.entropy * 100.0) / 100.0},
                {"mitre_techniques", f.mitre_techniques},
                {"indicators", f.indicators},
                {"description", f.description},
            });
        }

        nlohmann::json root = {
            {"schema", "traceql.behavior_rules.v1"},
            {"target_os", effective_os},
            {"finding_count", findings.size()},
            {"findings", std::move(findings_arr)},
        };
        return root.dump(2) + "\n";
    }

    std::string BehaviorRuleEmitter::toSigmaYaml(const std::vector<BehaviorFinding> &findings,
                                                 std::string_view target_os) {
        const std::string norm_os = normalizeOs(target_os);
        const std::string fallback_os = (norm_os == "auto") ? "cross-platform" : norm_os;

        if (findings.empty()) {
            return "# No behavioral risk findings exceeded thresholds.\n";
        }

        YAML::Emitter out;
        for (const auto &f : findings) {
            const std::string &row_os =
                (norm_os != "auto") ? norm_os : (f.target_os.empty() ? fallback_os : f.target_os);
            const std::string uuid = deterministicRuleUuid(f.rule_id, f.caller, row_os);

            out << YAML::BeginDoc;
            out << YAML::BeginMap;
            out << YAML::Key << "title" << YAML::Value << (f.title + " (" + f.caller + ")");
            out << YAML::Key << "id" << YAML::Value << uuid;
            out << YAML::Key << "status" << YAML::Value << "experimental";
            out << YAML::Key << "description" << YAML::Value << f.description;
            out << YAML::Key << "author" << YAML::Value << "TraceQL";

            if (!f.mitre_techniques.empty()) {
                out << YAML::Key << "tags" << YAML::Value << YAML::BeginSeq;
                for (const auto &tech : f.mitre_techniques) {
                    out << formatMitreSigmaTag(tech);
                }
                out << YAML::EndSeq;
            }

            out << YAML::Key << "logsource" << YAML::Value << YAML::BeginMap;
            if (row_os == "windows") {
                out << YAML::Key << "product" << YAML::Value << "windows";
                out << YAML::Key << "category" << YAML::Value << "process_creation";
            } else if (row_os == "linux") {
                out << YAML::Key << "product" << YAML::Value << "linux";
                out << YAML::Key << "category" << YAML::Value << "process_creation";
            } else if (row_os == "android") {
                out << YAML::Key << "product" << YAML::Value << "android";
                out << YAML::Key << "category" << YAML::Value << "application_behavior";
            } else {
                out << YAML::Key << "category" << YAML::Value << "behavioral_telemetry";
            }
            out << YAML::EndMap;

            out << YAML::Key << "detection" << YAML::Value << YAML::BeginMap;
            out << YAML::Key << "selection" << YAML::Value << YAML::BeginMap;
            out << YAML::Key << "RuleId" << YAML::Value << f.rule_id;
            out << YAML::Key << "CallerFunction" << YAML::Value << f.caller;
            if (!f.indicators.empty()) {
                out << YAML::Key << "BehavioralIndicators|contains" << YAML::Value << YAML::BeginSeq;
                for (const auto &ind : f.indicators) {
                    out << ind;
                }
                out << YAML::EndSeq;
            }
            out << YAML::EndMap;
            out << YAML::Key << "condition" << YAML::Value << "selection";
            out << YAML::EndMap;

            out << YAML::Key << "falsepositives" << YAML::Value << YAML::BeginSeq;
            out << "Legitimate JIT compilers, runtime loaders, or authorized instrumentation";
            out << YAML::EndSeq;

            out << YAML::Key << "level" << YAML::Value << (f.severity.empty() ? "medium" : f.severity);
            out << YAML::EndMap;
            out << YAML::EndDoc;
        }

        std::string yaml_str = out.c_str();
        if (!yaml_str.empty() && yaml_str.back() != '\n') {
            yaml_str.push_back('\n');
        }
        return yaml_str;
    }

    std::string BehaviorRuleEmitter::toSarif(const std::vector<BehaviorFinding> &findings, std::string_view target_os) {
        const std::string norm_os = normalizeOs(target_os);
        const std::string effective_os = (norm_os == "auto") ? "cross-platform" : norm_os;

        // Collect unique rules in order of appearance.
        std::vector<const BehaviorFinding *> unique_rules;
        std::unordered_map<std::string, size_t> rule_index_by_id;
        for (const auto &f : findings) {
            if (rule_index_by_id.find(f.rule_id) == rule_index_by_id.end()) {
                rule_index_by_id.emplace(f.rule_id, unique_rules.size());
                unique_rules.push_back(&f);
            }
        }

        nlohmann::json rules_arr = nlohmann::json::array();
        for (const BehaviorFinding *r_ptr : unique_rules) {
            const BehaviorFinding &r = *r_ptr;
            rules_arr.push_back({
                {"id", r.rule_id},
                {"name", r.title},
                {"shortDescription", {{"text", r.title}}},
                {"fullDescription", {{"text", r.description}}},
                {"defaultConfiguration", {{"level", sarifLevelFromSeverity(r.severity)}}},
                {"properties", {{"tags", r.mitre_techniques}}},
            });
        }

        nlohmann::json results_arr = nlohmann::json::array();
        for (const BehaviorFinding &f : findings) {
            const std::string &row_os = f.target_os.empty() ? effective_os : f.target_os;
            const auto rule_it = rule_index_by_id.find(f.rule_id);
            const size_t rule_idx = (rule_it != rule_index_by_id.end()) ? rule_it->second : 0;

            std::string msg_text = f.title;
            if (!f.caller.empty()) {
                msg_text += " in " + f.caller;
            }
            msg_text += " (risk=" + std::to_string(f.risk_score) + "): " + f.description;

            nlohmann::json result_obj = {
                {"ruleId", f.rule_id},
                {"ruleIndex", rule_idx},
                {"level", sarifLevelFromSeverity(f.severity)},
                {"message", {{"text", msg_text}}},
                {"properties",
                 {
                     {"caller", f.caller},
                     {"severity", f.severity},
                     {"target_os", row_os},
                     {"risk_score", f.risk_score},
                     {"entropy", std::round(f.entropy * 100.0) / 100.0},
                     {"mitre_techniques", f.mitre_techniques},
                     {"indicators", f.indicators},
                 }},
            };

            if (!f.file.empty() || !f.caller.empty()) {
                nlohmann::json loc_obj = nlohmann::json::object();
                if (!f.file.empty()) {
                    nlohmann::json phys = {
                        {"artifactLocation", {{"uri", f.file}}},
                    };
                    if (f.line > 0) {
                        nlohmann::json region = {{"startLine", f.line}};
                        if (f.column > 0) {
                            region["startColumn"] = f.column;
                        }
                        phys["region"] = std::move(region);
                    }
                    loc_obj["physicalLocation"] = std::move(phys);
                }
                if (!f.caller.empty()) {
                    loc_obj["logicalLocations"] = nlohmann::json::array({
                        {{"name", f.caller}, {"kind", "function"}},
                    });
                }
                result_obj["locations"] = nlohmann::json::array({std::move(loc_obj)});
            }

            results_arr.push_back(std::move(result_obj));
        }

        nlohmann::json root = {
            {"$schema",
             "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"},
            {"version", "2.1.0"},
            {"runs",
             nlohmann::json::array({
                 {
                     {"tool",
                      {
                          {"driver",
                           {
                               {"name", "TraceQL"},
                               {"informationUri", "https://clang.llvm.org/"},
                               {"rules", std::move(rules_arr)},
                           }},
                      }},
                     {"results", std::move(results_arr)},
                 },
             })},
        };
        return root.dump(2) + "\n";
    }

    bool BehaviorRuleEmitter::writeRulesFile(const std::string &output_path,
                                             const std::vector<BehaviorFinding> &findings, std::string_view target_os,
                                             BehaviorRuleFormat format) {
        std::ofstream out(output_path, std::ios::out | std::ios::trunc);
        if (!out.is_open()) {
            return false;
        }
        std::string content;
        switch (format) {
        case BehaviorRuleFormat::SigmaYaml:
            content = toSigmaYaml(findings, target_os);
            break;
        case BehaviorRuleFormat::Sarif:
            content = toSarif(findings, target_os);
            break;
        case BehaviorRuleFormat::Json:
        default:
            content = toJsonRules(findings, target_os);
            break;
        }
        out << content;
        return out.good();
    }

    bool BehaviorRuleEmitter::writeRulesFile(const std::string &output_path,
                                             const std::vector<BehaviorFinding> &findings, std::string_view target_os,
                                             bool as_yaml) {
        return writeRulesFile(output_path, findings, target_os,
                              as_yaml ? BehaviorRuleFormat::SigmaYaml : BehaviorRuleFormat::Json);
    }

} // namespace traceql
