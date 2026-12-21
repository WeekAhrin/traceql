#include "traceql_analysis/dataset_loader_internal.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace traceql {

    using namespace dataset_detail;


    void DatasetLoader::clear() {
        api_index_.clear();
        rules_.clear();
        loaded_files_.clear();
        ac_automaton_.clear();
        fallback_rule_ids_.clear();
    }

    void DatasetLoader::indexApiEntry(DatasetApiEntry entry) {
        if (entry.symbol.empty())
            return;
        api_index_[entry.symbol].push_back(std::move(entry));
    }

    void DatasetLoader::indexRuleForAhoCorasick(uint32_t rule_idx) {
        const DatasetRule &rule = rules_[rule_idx];
        bool indexed_any = false;
        bool has_unindexable = false;

        auto addPatternList = [&](const std::vector<std::string> &patterns) {
            for (const auto &pat : patterns) {
                const std::string_view core = extractStaticLiteralCore(pat);
                if (core.size() >= 4) {
                    ac_automaton_.addPattern(core, rule_idx);
                    indexed_any = true;
                } else {
                    has_unindexable = true;
                }
            }
        };

        for (const auto &[sel_name, patterns] : rule.selections) {
            (void)sel_name;
            addPatternList(patterns);
        }
        for (const auto &[sel_name, patterns] : rule.selection_all_of) {
            (void)sel_name;
            addPatternList(patterns);
        }
        addPatternList(rule.apis);
        addPatternList(rule.sequence);

        if (!rule.condition_expr.empty() && containsInsensitiveWordBoundary(rule.condition_expr, "not")) {
            has_unindexable = true;
        }

        if (!indexed_any || has_unindexable) {
            fallback_rule_ids_.push_back(rule_idx);
        }
    }

    size_t DatasetLoader::loadFile(const std::string &file_path) {
        return loadFileInternal(file_path, true);
    }

    size_t DatasetLoader::loadFileInternal(const std::string &file_path, bool build_ac) {
        std::ifstream ifs(file_path, std::ios::binary);
        if (!ifs.is_open()) {
            return 0;
        }
        std::ostringstream oss;
        oss << ifs.rdbuf();
        const std::string content = oss.str();

        const size_t prev_rules = rules_.size();
        size_t added = 0;
        const std::string ext = toLower(std::filesystem::path(file_path).extension().string());
        if (ext == ".yml" || ext == ".yaml") {
            added = parseSigmaYaml(content, file_path);
        } else if (ext == ".toml") {
            added = parseElasticToml(content, file_path);
        } else {
            added = parseJsonDataset(content, file_path);
        }
        if (added > 0) {
            loaded_files_.push_back(file_path);
        }
        for (size_t i = prev_rules; i < rules_.size(); ++i) {
            indexRuleForAhoCorasick(static_cast<uint32_t>(i));
        }
        if (build_ac && rules_.size() > prev_rules) {
            ac_automaton_.build();
        }
        return added;
    }

    size_t DatasetLoader::loadDirectory(const std::string &dir_path) {
        std::error_code ec;
        if (!std::filesystem::exists(dir_path, ec) || !std::filesystem::is_directory(dir_path, ec)) {
            return 0;
        }
        const size_t prev_rules = rules_.size();
        size_t total = 0;
        for (const auto &entry : std::filesystem::recursive_directory_iterator(
                 dir_path, std::filesystem::directory_options::skip_permission_denied, ec)) {
            if (!entry.is_regular_file(ec))
                continue;
            const std::string ext = toLower(entry.path().extension().string());
            if (ext == ".json" || ext == ".yml" || ext == ".yaml" || ext == ".toml") {
                total += loadFileInternal(entry.path().string(), false);
            }
        }
        if (rules_.size() > prev_rules) {
            ac_automaton_.build();
        }
        return total;
    }

    std::vector<DatasetApiEntry> DatasetLoader::matchSymbol(std::string_view symbol) const {
        std::vector<DatasetApiEntry> matches;
        if (auto it = api_index_.find(std::string(symbol)); it != api_index_.end()) {
            matches.insert(matches.end(), it->second.begin(), it->second.end());
        }
        const std::string short_sym = normalizeSymbolKey(symbol);
        if (short_sym != symbol) {
            if (auto it = api_index_.find(short_sym); it != api_index_.end()) {
                matches.insert(matches.end(), it->second.begin(), it->second.end());
            }
        }
        return matches;
    }

    std::vector<DatasetRule> DatasetLoader::matchSequence(const std::vector<std::string> &call_symbols) const {
        std::vector<DatasetRule> matched;
        for (const auto &rule : rules_) {
            if (rule.sequence.empty())
                continue;
            size_t seq_idx = 0;
            for (const auto &sym : call_symbols) {
                const std::string short_sym = normalizeSymbolKey(sym);
                if (sym == rule.sequence[seq_idx] || short_sym == rule.sequence[seq_idx]) {
                    ++seq_idx;
                    if (seq_idx == rule.sequence.size()) {
                        matched.push_back(rule);
                        break;
                    }
                }
            }
        }
        return matched;
    }

    std::vector<DatasetRule> DatasetLoader::matchIndicators(const std::vector<std::string> &indicators) const {
        std::vector<DatasetRule> matched;
        if (indicators.empty()) {
            return matched;
        }

        std::vector<uint32_t> candidate_ids;
        candidate_ids.reserve(fallback_rule_ids_.size() + 32);
        for (const auto &ind : indicators) {
            ac_automaton_.matchAll(ind, candidate_ids);
        }
        candidate_ids.insert(candidate_ids.end(), fallback_rule_ids_.begin(), fallback_rule_ids_.end());
        std::sort(candidate_ids.begin(), candidate_ids.end());
        candidate_ids.erase(std::unique(candidate_ids.begin(), candidate_ids.end()), candidate_ids.end());

        for (const uint32_t rule_idx : candidate_ids) {
            if (rule_idx >= rules_.size())
                continue;
            const auto &rule = rules_[rule_idx];
            bool is_match = false;

            if (!rule.condition_expr.empty() && !rule.selections.empty()) {
                if (const auto ast = parseSigmaCondition(rule.condition_expr)) {
                    is_match = evalSigmaCondNode(*ast, rule, indicators);
                    if (is_match) {
                        bool has_multi_item_sel = false;
                        for (const auto &[sel_name, patterns] : rule.selections) {
                            (void)sel_name;
                            if (patterns.size() >= 2) {
                                has_multi_item_sel = true;
                                break;
                            }
                        }
                        if (has_multi_item_sel) {
                            size_t hit_count = 0;
                            bool has_strong_evidence = false;
                            for (const auto &ind : indicators) {
                                bool ind_hit = false;
                                for (const auto &[sel_name, patterns] : rule.selections) {
                                    (void)sel_name;
                                    for (const auto &pat : patterns) {
                                        if (matchIndicatorPattern(pat, ind)) {
                                            ind_hit = true;
                                            break;
                                        }
                                    }
                                    if (ind_hit)
                                        break;
                                }
                                if (ind_hit) {
                                    ++hit_count;
                                    if (isCommandOrPathIndicator(ind) || (ind.size() >= 8 && !isGenericEnvToken(ind))) {
                                        has_strong_evidence = true;
                                    }
                                }
                            }
                            if (hit_count <= 1 && !has_strong_evidence) {
                                is_match = false;
                            }
                        }
                    }
                }
            } else if (!rule.selections.empty()) {
                for (const auto &[sel_name, patterns] : rule.selections) {
                    (void)patterns;
                    if (evalRuleSelection(rule, sel_name, indicators)) {
                        is_match = true;
                        break;
                    }
                }
            } else if (!rule.apis.empty()) {
                is_match = selectionMatchesIndicators(rule.apis, indicators);
            } else if (!rule.sequence.empty()) {
                size_t seq_idx = 0;
                for (const auto &ind : indicators) {
                    const std::string short_ind = normalizeSymbolKey(ind);
                    if (ind == rule.sequence[seq_idx] || short_ind == rule.sequence[seq_idx]) {
                        ++seq_idx;
                        if (seq_idx == rule.sequence.size()) {
                            is_match = true;
                            break;
                        }
                    }
                }
            }

            if (is_match) {
                matched.push_back(rule);
            }
        }

        // Match LOLBAS binary names against command/path/executable indicators.
        bool has_cmd_or_path = false;
        for (const auto &ind : indicators) {
            if (isCommandOrPathIndicator(ind)) {
                has_cmd_or_path = true;
                break;
            }
        }
        if (has_cmd_or_path) {
            std::vector<std::string> seen_lolbas_ids;
            for (const auto &[sym, entries] : api_index_) {
                if (sym.size() < 4)
                    continue;
                for (const auto &entry : entries) {
                    if (entry.category != "LOLBAS")
                        continue;
                    bool sym_matched = false;
                    for (const auto &ind : indicators) {
                        if (!isCommandOrPathIndicator(ind))
                            continue;
                        if (containsInsensitiveWordBoundary(ind, entry.symbol)) {
                            sym_matched = true;
                            break;
                        }
                    }
                    if (!sym_matched)
                        continue;
                    if (std::find(seen_lolbas_ids.begin(), seen_lolbas_ids.end(), entry.rule_id) !=
                        seen_lolbas_ids.end()) {
                        continue;
                    }
                    seen_lolbas_ids.push_back(entry.rule_id);
                    DatasetRule lolbas_rule;
                    lolbas_rule.rule_id = entry.rule_id;
                    lolbas_rule.title = entry.title;
                    lolbas_rule.severity = entry.severity;
                    lolbas_rule.risk_score = entry.risk_score;
                    lolbas_rule.target_os = "windows";
                    lolbas_rule.description = entry.description;
                    lolbas_rule.apis.push_back(entry.symbol);
                    lolbas_rule.mitre_techniques = entry.mitre_techniques;
                    lolbas_rule.source_file = entry.source_file;
                    matched.push_back(std::move(lolbas_rule));
                }
            }
        }

        return matched;
    }

} // namespace traceql
