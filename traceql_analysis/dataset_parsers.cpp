#include "traceql_analysis/dataset_loader_internal.h"

#include <algorithm>
#include <cctype>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <yaml-cpp/yaml.h>

namespace traceql {

    using namespace dataset_detail;

    size_t DatasetLoader::parseJsonDataset(const std::string &content, const std::string &source_file) {
        const nlohmann::json root = nlohmann::json::parse(content, nullptr, false);
        if (root.is_discarded()) {
            return 0;
        }

        auto getString = [](const nlohmann::json &obj, const char *key, std::string_view def = "") -> std::string {
            if (!obj.is_object())
                return std::string(def);
            auto it = obj.find(key);
            if (it != obj.end() && it->is_string()) {
                return it->get<std::string>();
            }
            return std::string(def);
        };

        auto getUInt = [](const nlohmann::json &obj, const char *key, uint32_t def = 0) -> uint32_t {
            if (!obj.is_object())
                return def;
            auto it = obj.find(key);
            if (it != obj.end() && it->is_number()) {
                const double v = it->get<double>();
                if (v >= 0.0) {
                    return static_cast<uint32_t>(v);
                }
            }
            return def;
        };

        auto getStringArray = [](const nlohmann::json &obj, const char *key) -> std::vector<std::string> {
            std::vector<std::string> out;
            if (!obj.is_object())
                return out;
            auto it = obj.find(key);
            if (it != obj.end() && it->is_array()) {
                for (const auto &item : *it) {
                    if (item.is_string()) {
                        std::string s = item.get<std::string>();
                        if (!s.empty()) {
                            out.push_back(std::move(s));
                        }
                    }
                }
            }
            return out;
        };

        size_t count = 0;

        auto ingestRuleObj = [&](const nlohmann::json &obj) {
            DatasetRule rule;
            rule.rule_id = getString(obj, "id", getString(obj, "rule_id", "DS-RULE"));
            rule.title = getString(obj, "title", getString(obj, "name", rule.rule_id));
            rule.severity = getString(obj, "severity", getString(obj, "level", "medium"));
            rule.risk_score = getUInt(obj, "risk_score", getUInt(obj, "risk", severityToRisk(rule.severity)));
            rule.target_os = getString(obj, "target_os", "auto");
            rule.description = getString(obj, "description");
            rule.apis = getStringArray(obj, "apis");
            if (rule.apis.empty()) {
                rule.apis = getStringArray(obj, "symbols");
            }
            rule.sequence = getStringArray(obj, "sequence");
            if (rule.sequence.empty()) {
                rule.sequence = getStringArray(obj, "chain");
            }
            rule.mitre_techniques = getStringArray(obj, "mitre");
            if (rule.mitre_techniques.empty()) {
                rule.mitre_techniques = getStringArray(obj, "mitre_techniques");
            }
            rule.source_file = source_file;

            for (const auto &api : rule.apis) {
                DatasetApiEntry entry;
                entry.symbol = api;
                entry.category = getString(obj, "category", "DatasetRule");
                entry.severity = rule.severity;
                entry.risk_score = rule.risk_score;
                entry.rule_id = rule.rule_id;
                entry.title = rule.title;
                entry.description = rule.description;
                entry.mitre_techniques = rule.mitre_techniques;
                entry.source_file = source_file;
                indexApiEntry(std::move(entry));
                ++count;
            }

            if (!rule.sequence.empty() || !rule.apis.empty()) {
                rules_.push_back(std::move(rule));
                ++count;
            }
        };

        // Case 1: { "rules": [...] } or { "apis": [...] }
        if (root.is_object()) {
            if (auto rules_it = root.find("rules"); rules_it != root.end() && rules_it->is_array()) {
                for (const auto &item : *rules_it) {
                    if (item.is_object()) {
                        ingestRuleObj(item);
                    }
                }
                return count;
            }

            // Case 2: Nested category-grouped MalAPI object or flat MalAPI-style object.
            for (const auto &[key, val] : root.items()) {
                if (!val.is_object())
                    continue;

                bool is_category_group = false;
                if (!val.contains("description") && !val.contains("category") && !val.contains("severity") &&
                    !val.contains("risk_score") && !val.contains("risk") && !val.contains("rule_id") &&
                    !val.contains("title") && !val.contains("dll")) {
                    for (const auto &[sub_k, sub_v] : val.items()) {
                        (void)sub_k;
                        if (sub_v.is_object()) {
                            is_category_group = true;
                            break;
                        }
                    }
                }

                if (is_category_group) {
                    for (const auto &[api_name, api_val] : val.items()) {
                        if (!api_val.is_object())
                            continue;
                        DatasetApiEntry entry;
                        entry.symbol = api_name;
                        entry.category = getString(api_val, "category", key);
                        entry.severity = getString(api_val, "severity", "high");
                        entry.risk_score = getUInt(
                            api_val, "risk_score", getUInt(api_val, "risk", categoryToDefaultRisk(entry.category)));
                        entry.rule_id = getString(api_val, "rule_id", "DS-API-" + api_name);
                        entry.title = getString(api_val, "title", api_name + " (" + entry.category + ")");
                        entry.description = getString(api_val, "description");
                        entry.mitre_techniques = getStringArray(api_val, "mitre");
                        entry.source_file = source_file;
                        indexApiEntry(std::move(entry));
                        ++count;
                    }
                    continue;
                }

                DatasetApiEntry entry;
                entry.symbol = key;
                entry.category = getString(val, "category", "ExternalDataset");
                entry.severity = getString(val, "severity", "high");
                entry.risk_score =
                    getUInt(val, "risk_score", getUInt(val, "risk", categoryToDefaultRisk(entry.category)));
                entry.rule_id = getString(val, "rule_id", "DS-API-" + key);
                entry.title = getString(val, "title", key + " (" + entry.category + ")");
                entry.description = getString(val, "description");
                entry.mitre_techniques = getStringArray(val, "mitre");
                entry.source_file = source_file;
                indexApiEntry(std::move(entry));
                ++count;
            }
            return count;
        }

        // Case 3: Top-level array of API entries, LOLBAS entries, or rules
        if (root.is_array()) {
            for (const auto &item : root) {
                if (!item.is_object())
                    continue;
                if (item.contains("apis") || item.contains("sequence") || item.contains("chain")) {
                    ingestRuleObj(item);
                } else {
                    const bool is_lolbas =
                        item.contains("Name") && !item.contains("name") && !item.contains("symbol");
                    std::string sym = getString(item, "name", getString(item, "symbol", getString(item, "Name")));
                    if (!sym.empty()) {
                        DatasetApiEntry entry;
                        entry.symbol = std::move(sym);
                        if (is_lolbas) {
                            entry.category = getString(item, "category", "LOLBAS");
                            entry.severity = getString(item, "severity", "medium");
                            entry.risk_score = getUInt(item, "risk_score", getUInt(item, "risk", 50));
                            entry.rule_id = getString(item, "id", "LOLBAS-" + entry.symbol);
                            entry.title = getString(item, "title", entry.symbol + " (LOLBAS)");
                            entry.description = getString(item, "Description", getString(item, "description"));
                            if (auto cmds_it = item.find("Commands"); cmds_it != item.end() && cmds_it->is_array()) {
                                for (const auto &cmd : *cmds_it) {
                                    if (!cmd.is_object())
                                        continue;
                                    appendUnique(entry.mitre_techniques, getString(cmd, "MitreID"));
                                }
                            }
                        } else {
                            entry.category = getString(item, "category", "ExternalDataset");
                            entry.severity = getString(item, "severity", "medium");
                            entry.risk_score = getUInt(item, "risk_score",
                                                       getUInt(item, "risk", categoryToDefaultRisk(entry.category)));
                            entry.rule_id = getString(item, "id", "DS-API-" + entry.symbol);
                            entry.title = getString(item, "title", entry.symbol);
                            entry.description = getString(item, "description");
                            entry.mitre_techniques = getStringArray(item, "mitre");
                        }
                        entry.source_file = source_file;
                        indexApiEntry(std::move(entry));
                        ++count;
                    }
                }
            }
        }

        return count;
    }

    size_t DatasetLoader::parseSigmaYaml(const std::string &content, const std::string &source_file) {
        std::vector<YAML::Node> docs;
        try {
            docs = YAML::LoadAll(content);
        } catch (const YAML::Exception &) {
            return 0;
        }

        size_t count = 0;

        for (const YAML::Node &doc : docs) {
            if (!doc.IsMap())
                continue;

            DatasetRule current;

            auto addSelectionItem = [&](const std::string &sel_name, std::string raw_item, SigmaModifier mod,
                                        bool require_all) {
                if (raw_item.empty())
                    return;
                const std::string transformed = applySigmaModifier(raw_item, mod);
                if (!sel_name.empty()) {
                    if (require_all) {
                        appendUnique(current.selection_all_of[sel_name], transformed);
                    } else {
                        appendUnique(current.selections[sel_name], transformed);
                    }
                }
                const std::string low_sel = toLower(sel_name);
                const bool is_filter = (low_sel.rfind("filter", 0) == 0);
                if (!is_filter && !require_all && mod != SigmaModifier::Regex &&
                    raw_item.find('*') == std::string::npos && raw_item.find('?') == std::string::npos &&
                    raw_item != "selection" && raw_item != "condition") {
                    appendUnique(current.apis, std::move(raw_item));
                }
            };

            auto ingestSelectionNode = [&](auto &self, const std::string &sel_name, const YAML::Node &node,
                                           SigmaModifier mod, bool require_all) -> void {
                if (node.IsScalar()) {
                    std::string item = node.as<std::string>("");
                    if (!item.empty() && item != "selection" && item != "condition") {
                        addSelectionItem(sel_name, std::move(item), mod, require_all);
                    }
                } else if (node.IsSequence()) {
                    for (const auto &elem : node) {
                        if (elem.IsMap()) {
                            for (const auto &sub_kv : elem) {
                                const std::string field_key = sub_kv.first.as<std::string>("");
                                const SigmaModifier sub_mod = parseSigmaFieldModifiers(field_key);
                                const bool sub_all = hasSigmaAllModifier(field_key);
                                self(self, sel_name, sub_kv.second, sub_mod, sub_all);
                            }
                        } else {
                            self(self, sel_name, elem, mod, require_all);
                        }
                    }
                } else if (node.IsMap()) {
                    for (const auto &sub_kv : node) {
                        const std::string field_key = sub_kv.first.as<std::string>("");
                        const SigmaModifier sub_mod = parseSigmaFieldModifiers(field_key);
                        const bool sub_all = hasSigmaAllModifier(field_key);
                        self(self, sel_name, sub_kv.second, sub_mod, sub_all);
                    }
                }
            };

            if (const auto title_node = doc["title"]; title_node && title_node.IsScalar()) {
                current.title = title_node.as<std::string>("");
            }
            if (const auto id_node = doc["id"]; id_node && id_node.IsScalar()) {
                current.rule_id = id_node.as<std::string>("");
            }
            if (const auto level_node = doc["level"]; level_node && level_node.IsScalar()) {
                current.severity = level_node.as<std::string>("");
            }
            if (const auto desc_node = doc["description"]; desc_node && desc_node.IsScalar()) {
                current.description = desc_node.as<std::string>("");
            }
            if (const auto ls_node = doc["logsource"]; ls_node && ls_node.IsMap()) {
                if (const auto prod_node = ls_node["product"]; prod_node && prod_node.IsScalar()) {
                    current.target_os = prod_node.as<std::string>("");
                }
            }
            if (const auto tags_node = doc["tags"]; tags_node && tags_node.IsSequence()) {
                for (const auto &tag_node : tags_node) {
                    if (!tag_node.IsScalar())
                        continue;
                    std::string tag = tag_node.as<std::string>("");
                    const std::string lower_tag = toLower(tag);
                    if (lower_tag.rfind("attack.t", 0) == 0) {
                        std::string tid = tag.substr(7);
                        for (char &c : tid) {
                            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
                        }
                        current.mitre_techniques.push_back(std::move(tid));
                    }
                }
            }

            if (const auto det_node = doc["detection"]; det_node && det_node.IsMap()) {
                for (const auto &det_kv : det_node) {
                    const std::string key = det_kv.first.as<std::string>("");
                    const YAML::Node &val = det_kv.second;
                    if (key == "condition") {
                        if (val.IsScalar()) {
                            current.condition_expr = val.as<std::string>("");
                        }
                    } else if (key == "sequence") {
                        if (val.IsSequence()) {
                            for (const auto &elem : val) {
                                if (!elem.IsScalar())
                                    continue;
                                std::string item = elem.as<std::string>("");
                                if (!item.empty() && item != "selection" && item != "condition") {
                                    current.sequence.push_back(std::move(item));
                                }
                            }
                        }
                    } else if (!key.empty()) {
                        current.selections[key];
                        ingestSelectionNode(ingestSelectionNode, key, val, SigmaModifier::None, false);
                    }
                }
            }

            if (current.title.empty() && current.apis.empty() && current.sequence.empty() &&
                current.selections.empty()) {
                continue;
            }
            if (current.rule_id.empty()) {
                current.rule_id = "SIGMA-" + std::to_string(rules_.size() + 1);
            }
            current.risk_score = severityToRisk(current.severity);
            current.source_file = source_file;
            for (const auto &api : current.apis) {
                if (!isCleanApiSymbol(api))
                    continue;
                DatasetApiEntry entry;
                entry.symbol = api;
                entry.category = "SigmaRule";
                entry.severity = current.severity;
                entry.risk_score = current.risk_score;
                entry.rule_id = current.rule_id;
                entry.title = current.title;
                entry.description = current.description;
                entry.mitre_techniques = current.mitre_techniques;
                entry.source_file = source_file;
                indexApiEntry(std::move(entry));
                ++count;
            }
            if (!current.apis.empty() || !current.sequence.empty() || !current.selections.empty()) {
                rules_.push_back(std::move(current));
                ++count;
            }
        }

        return count;
    }

    size_t DatasetLoader::parseElasticToml(const std::string &content, const std::string &source_file) {
        DatasetRule rule;
        rule.severity = "medium";
        rule.risk_score = 65;

        std::string query_text;
        std::string section;
        bool has_severity = false;
        bool has_risk_score = false;

        enum class MultilineTarget { None, Description, Query };
        MultilineTarget ml_target = MultilineTarget::None;
        std::string ml_delim;
        std::string ml_buf;

        enum class ArrayTarget { None, Tags, OsList };
        ArrayTarget arr_target = ArrayTarget::None;
        std::string arr_buf;

        auto applyOsList = [&](const std::vector<std::string> &os_items) {
            if (os_items.empty())
                return;
            std::string joined;
            for (const auto &os : os_items) {
                const std::string low = toLower(os);
                if (low == "linux" || low == "windows" || low == "macos") {
                    if (!joined.empty())
                        joined.push_back(',');
                    joined += low;
                }
            }
            if (!joined.empty()) {
                rule.target_os = std::move(joined);
            }
        };

        auto applyTags = [&](const std::vector<std::string> &tags) {
            std::vector<std::string> os_from_tags;
            for (const auto &tag : tags) {
                const std::string low = toLower(tag);
                if (low == "linux" || low == "windows" || low == "macos") {
                    os_from_tags.push_back(low);
                } else if (tag.size() >= 5 && (tag[0] == 'T' || tag[0] == 't') &&
                           std::isdigit(static_cast<unsigned char>(tag[1]))) {
                    std::string tid = tag;
                    tid[0] = 'T';
                    appendUnique(rule.mitre_techniques, std::move(tid));
                } else if (low.rfind("attack.t", 0) == 0 && tag.size() >= 12) {
                    std::string tid = tag.substr(7);
                    for (char &ch : tid) {
                        ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
                    }
                    appendUnique(rule.mitre_techniques, std::move(tid));
                }
            }
            if (rule.target_os == "auto" && !os_from_tags.empty()) {
                applyOsList(os_from_tags);
            }
        };

        std::istringstream iss(content);
        std::string line;
        while (std::getline(iss, line)) {
            if (ml_target != MultilineTarget::None) {
                const size_t end_pos = line.find(ml_delim);
                if (end_pos != std::string::npos) {
                    ml_buf.append(line.substr(0, end_pos));
                    if (ml_target == MultilineTarget::Description) {
                        rule.description = trim(ml_buf);
                    } else if (ml_target == MultilineTarget::Query) {
                        query_text = std::move(ml_buf);
                    }
                    ml_target = MultilineTarget::None;
                    ml_buf.clear();
                    ml_delim.clear();
                } else {
                    ml_buf.append(line);
                    ml_buf.push_back('\n');
                }
                continue;
            }

            if (arr_target != ArrayTarget::None) {
                arr_buf.append(line);
                arr_buf.push_back('\n');
                if (line.find(']') != std::string::npos) {
                    const auto items = parseTomlStringList(arr_buf);
                    if (arr_target == ArrayTarget::Tags) {
                        applyTags(items);
                    } else if (arr_target == ArrayTarget::OsList) {
                        applyOsList(items);
                    }
                    arr_target = ArrayTarget::None;
                    arr_buf.clear();
                }
                continue;
            }

            const std::string t = trim(line);
            if (t.empty() || t[0] == '#')
                continue;

            if (t.front() == '[') {
                size_t start = 1;
                while (start < t.size() && t[start] == '[')
                    ++start;
                size_t end = t.find(']', start);
                if (end != std::string::npos) {
                    section = toLower(trim(std::string_view(t).substr(start, end - start)));
                }
                continue;
            }

            const size_t eq_pos = t.find('=');
            if (eq_pos == std::string::npos)
                continue;

            const std::string key = toLower(trim(std::string_view(t).substr(0, eq_pos)));
            const std::string val_raw = trim(std::string_view(t).substr(eq_pos + 1));

            // Check for multiline string start (""" or ''')
            if (val_raw.rfind("\"\"\"", 0) == 0 || val_raw.rfind("'''", 0) == 0) {
                const std::string delim = val_raw.substr(0, 3);
                const std::string rest = val_raw.substr(3);
                const size_t close_pos = rest.find(delim);
                if (close_pos != std::string::npos) {
                    const std::string extracted = trim(rest.substr(0, close_pos));
                    if (key == "description" && (section.empty() || section == "rule")) {
                        rule.description = extracted;
                    } else if (key == "query" && (section.empty() || section == "rule")) {
                        query_text = extracted;
                    }
                } else if (key == "description" && (section.empty() || section == "rule")) {
                    ml_target = MultilineTarget::Description;
                    ml_delim = delim;
                    ml_buf = rest + "\n";
                } else if (key == "query" && (section.empty() || section == "rule")) {
                    ml_target = MultilineTarget::Query;
                    ml_delim = delim;
                    ml_buf = rest + "\n";
                }
                continue;
            }

            // Check for multiline array start
            if (!val_raw.empty() && val_raw.front() == '[' && val_raw.find(']') == std::string::npos) {
                if ((key == "tags" || key == "os_list") && (section.empty() || section == "rule")) {
                    arr_target = (key == "tags") ? ArrayTarget::Tags : ArrayTarget::OsList;
                    arr_buf = val_raw + "\n";
                }
                continue;
            }

            const bool in_rule_section = section.empty() || section == "rule";
            const bool in_threat_section =
                section.find("threat") != std::string::npos && section.find("tactic") == std::string::npos;

            if (in_rule_section) {
                if (key == "id" || key == "rule_id") {
                    rule.rule_id = stripQuotes(val_raw);
                } else if (key == "name") {
                    rule.title = stripQuotes(val_raw);
                } else if (key == "severity") {
                    rule.severity = toLower(stripQuotes(val_raw));
                    has_severity = true;
                    if (!has_risk_score) {
                        rule.risk_score = severityToRisk(rule.severity);
                    }
                } else if (key == "risk_score") {
                    try {
                        const long parsed = std::stol(stripQuotes(val_raw));
                        if (parsed >= 0) {
                            rule.risk_score = static_cast<uint32_t>(parsed);
                            has_risk_score = true;
                        }
                    } catch (...) {
                    }
                } else if (key == "description") {
                    rule.description = stripQuotes(val_raw);
                } else if (key == "query") {
                    query_text = stripQuotes(val_raw);
                } else if (key == "os_list" || key == "os") {
                    if (!val_raw.empty() && val_raw.front() == '[') {
                        applyOsList(parseTomlStringList(val_raw));
                    } else {
                        applyOsList({stripQuotes(val_raw)});
                    }
                } else if (key == "tags") {
                    applyTags(parseTomlStringList(val_raw));
                }
            } else if (in_threat_section && key == "id") {
                std::string tid = stripQuotes(val_raw);
                if (tid.size() >= 5 && (tid[0] == 'T' || tid[0] == 't') &&
                    std::isdigit(static_cast<unsigned char>(tid[1]))) {
                    tid[0] = 'T';
                    appendUnique(rule.mitre_techniques, std::move(tid));
                }
            }
        }

        if (rule.title.empty() && rule.rule_id.empty() && query_text.empty()) {
            return 0;
        }
        if (rule.rule_id.empty()) {
            rule.rule_id = "ELASTIC-" + std::to_string(rules_.size() + 1);
        }
        if (rule.title.empty()) {
            rule.title = rule.rule_id;
        }
        if (!has_risk_score && has_severity) {
            rule.risk_score = severityToRisk(rule.severity);
        }
        rule.source_file = source_file;
        extractElasticRuleIndicators(query_text, rule.title, rule.description, rule);

        size_t count = 0;
        for (const auto &api : rule.apis) {
            if (!isCleanApiSymbol(api))
                continue;
            DatasetApiEntry entry;
            entry.symbol = api;
            entry.category = "ElasticRule";
            entry.severity = rule.severity;
            entry.risk_score = rule.risk_score;
            entry.rule_id = rule.rule_id;
            entry.title = rule.title;
            entry.description = rule.description;
            entry.mitre_techniques = rule.mitre_techniques;
            entry.source_file = source_file;
            indexApiEntry(std::move(entry));
            ++count;
        }

        rules_.push_back(std::move(rule));
        ++count;
        return count;
    }

} // namespace traceql
