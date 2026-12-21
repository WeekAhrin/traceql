#include "traceql_analysis/dataset_loader_internal.h"

#include <algorithm>
#include <cctype>
#include <regex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace traceql::dataset_detail {

        bool isCommandOrPathIndicator(std::string_view ind) {
            if (ind.empty())
                return false;
            bool has_ws_or_path = false;
            for (char ch : ind) {
                if (std::isspace(static_cast<unsigned char>(ch)) || ch == '/' || ch == '\\') {
                    has_ws_or_path = true;
                    break;
                }
            }
            if (has_ws_or_path)
                return true;

            const std::string low = toLower(ind);
            static constexpr std::string_view kExecExts[] = {".exe", ".dll", ".so", ".bat", ".cmd",
                                                             ".ps1", ".vbs", ".sh", ".py"};
            for (std::string_view ext : kExecExts) {
                if (low.size() > ext.size() && low.compare(low.size() - ext.size(), ext.size(), ext) == 0) {
                    return true;
                }
            }
            return false;
        }

        bool matchWildcardInsensitive(std::string_view pattern, std::string_view text) {
            size_t p = 0;
            size_t t = 0;
            size_t star_p = std::string_view::npos;
            size_t star_t = 0;

            while (t < text.size()) {
                if (p < pattern.size() &&
                    (pattern[p] == '?' || std::tolower(static_cast<unsigned char>(pattern[p])) ==
                                              std::tolower(static_cast<unsigned char>(text[t])))) {
                    ++p;
                    ++t;
                } else if (p < pattern.size() && pattern[p] == '*') {
                    star_p = p++;
                    star_t = t;
                } else if (star_p != std::string_view::npos) {
                    p = star_p + 1;
                    t = ++star_t;
                } else {
                    return false;
                }
            }
            while (p < pattern.size() && pattern[p] == '*') {
                ++p;
            }
            return p == pattern.size();
        }

        bool containsInsensitiveWordBoundary(std::string_view haystack, std::string_view needle) {
            if (needle.empty() || haystack.size() < needle.size())
                return false;
            const bool need_left = isIdentifierChar(needle.front());
            const bool need_right = isIdentifierChar(needle.back());
            for (size_t pos = 0; pos + needle.size() <= haystack.size(); ++pos) {
                bool eq = true;
                for (size_t j = 0; j < needle.size(); ++j) {
                    if (std::tolower(static_cast<unsigned char>(haystack[pos + j])) !=
                        std::tolower(static_cast<unsigned char>(needle[j]))) {
                        eq = false;
                        break;
                    }
                }
                if (!eq)
                    continue;
                const bool left_ok = !need_left || pos == 0 || !isIdentifierChar(haystack[pos - 1]);
                const bool right_ok = !need_right || (pos + needle.size() == haystack.size()) ||
                                      !isIdentifierChar(haystack[pos + needle.size()]);
                if (left_ok && right_ok) {
                    return true;
                }
            }
            return false;
        }

        bool equalsInsensitive(std::string_view a, std::string_view b) {
            if (a.size() != b.size())
                return false;
            for (size_t i = 0; i < a.size(); ++i) {
                if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) {
                    return false;
                }
            }
            return true;
        }

        bool isGenericEnvToken(std::string_view token) {
            static constexpr std::string_view kGenericEnv[] = {
                "PATH", "HOME", "USER", "SHELL", "TERM", "PWD", "LANG", "TMP",
                "TEMP", "LOGNAME", "HOST", "HOSTNAME", "MAIL", "EDITOR"};
            for (std::string_view tok : kGenericEnv) {
                if (equalsInsensitive(token, tok)) {
                    return true;
                }
            }
            return false;
        }

        size_t countNonWildcardChars(std::string_view s) {
            size_t count = 0;
            for (const char ch : s) {
                if (ch != '*' && ch != '?') {
                    ++count;
                }
            }
            return count;
        }

        bool matchIndicatorPattern(std::string_view pattern, std::string_view indicator) {
            if (pattern.empty())
                return false;
            if (pattern.rfind(kRegexPrefix, 0) == 0) {
                const std::string_view raw_re = pattern.substr(kRegexPrefix.size());
                try {
                    const std::regex re(raw_re.begin(), raw_re.end(),
                                        std::regex_constants::ECMAScript | std::regex_constants::icase);
                    return std::regex_search(indicator.begin(), indicator.end(), re);
                } catch (const std::regex_error &) {
                    return false;
                }
            }

            const bool has_wild =
                (pattern.find('*') != std::string_view::npos || pattern.find('?') != std::string_view::npos);
            const std::string short_ind = normalizeSymbolKey(indicator);
            const bool ind_is_cmd_or_path = isCommandOrPathIndicator(indicator);
            const bool ind_is_generic_env = isGenericEnvToken(indicator);

            if (!has_wild) {
                if (ind_is_generic_env && !ind_is_cmd_or_path) {
                    return false;
                }
                if (equalsInsensitive(pattern, indicator) ||
                    (short_ind != indicator && equalsInsensitive(pattern, short_ind))) {
                    return !ind_is_generic_env;
                }
                if (ind_is_cmd_or_path && pattern.size() >= 5 && containsInsensitiveWordBoundary(indicator, pattern)) {
                    return true;
                }
                return false;
            }

            size_t start = 0;
            size_t end = pattern.size();
            while (start < end && (pattern[start] == '*' || pattern[start] == '?'))
                ++start;
            while (end > start && (pattern[end - 1] == '*' || pattern[end - 1] == '?'))
                --end;
            const std::string_view core = pattern.substr(start, end - start);
            if (core.empty())
                return false;

            const size_t core_non_wild = countNonWildcardChars(core);
            if (isGenericEnvToken(core) && !ind_is_cmd_or_path) {
                return false;
            }
            if (ind_is_generic_env && !ind_is_cmd_or_path) {
                return false;
            }

            const bool core_has_wild =
                (core.find('*') != std::string_view::npos || core.find('?') != std::string_view::npos);

            if (core_has_wild) {
                return ind_is_cmd_or_path && core_non_wild >= 5 && matchWildcardInsensitive(pattern, indicator);
            }

            const bool lead_wild = (start > 0);
            const bool trail_wild = (end < pattern.size());

            if (lead_wild && trail_wild) {
                if (!ind_is_cmd_or_path) {
                    return !ind_is_generic_env &&
                           (equalsInsensitive(core, indicator) ||
                            (short_ind != indicator && equalsInsensitive(core, short_ind)));
                }
                if (core_non_wild < 5) {
                    return false;
                }
                return containsInsensitiveWordBoundary(indicator, core);
            }

            if (ind_is_cmd_or_path && core_non_wild < 5) {
                return false;
            }

            if (lead_wild) {
                auto matchesSuffix = [&](std::string_view target) -> bool {
                    if (target.size() < core.size())
                        return false;
                    const size_t pos = target.size() - core.size();
                    if (!equalsInsensitive(target.substr(pos), core))
                        return false;
                    if (pos > 0 && isIdentifierChar(core.front()) && isIdentifierChar(target[pos - 1])) {
                        return false;
                    }
                    return true;
                };
                return matchesSuffix(indicator) || (short_ind != indicator && matchesSuffix(short_ind));
            }

            // trail_wild only (prefix*)
            auto matchesPrefix = [&](std::string_view target) -> bool {
                if (target.size() < core.size())
                    return false;
                if (!equalsInsensitive(target.substr(0, core.size()), core))
                    return false;
                if (target.size() > core.size() && isIdentifierChar(core.back())) {
                    const unsigned char next_ch = static_cast<unsigned char>(target[core.size()]);
                    if (std::isalpha(next_ch) != 0 || next_ch == '_') {
                        return false;
                    }
                }
                return true;
            };
            return matchesPrefix(indicator) || (short_ind != indicator && matchesPrefix(short_ind));
        }

        bool selectionMatchesIndicators(const std::vector<std::string> &patterns,
                                        const std::vector<std::string> &indicators) {
            for (const auto &pat : patterns) {
                for (const auto &ind : indicators) {
                    if (matchIndicatorPattern(pat, ind)) {
                        return true;
                    }
                }
            }
            return false;
        }

        bool selectionMatchesAllPatterns(const std::vector<std::string> &patterns,
                                         const std::vector<std::string> &indicators) {
            if (patterns.empty())
                return false;
            for (const auto &pat : patterns) {
                bool matched_one = false;
                for (const auto &ind : indicators) {
                    if (matchIndicatorPattern(pat, ind)) {
                        matched_one = true;
                        break;
                    }
                }
                if (!matched_one)
                    return false;
            }
            return true;
        }

        bool evalRuleSelection(const DatasetRule &rule, const std::string &sel_name,
                               const std::vector<std::string> &indicators) {
            const auto it = rule.selections.find(sel_name);
            const auto all_it = rule.selection_all_of.find(sel_name);
            const bool has_any = (it != rule.selections.end() && !it->second.empty());
            const bool has_all = (all_it != rule.selection_all_of.end() && !all_it->second.empty());
            if (!has_any && !has_all)
                return false;
            if (has_any && !selectionMatchesIndicators(it->second, indicators))
                return false;
            if (has_all && !selectionMatchesAllPatterns(all_it->second, indicators))
                return false;
            return true;
        }


        class SigmaConditionParser {
          public:
            explicit SigmaConditionParser(std::string_view expr) : expr_(expr) {
                tokenize();
            }

            std::unique_ptr<SigmaCondNode> parse() {
                if (tokens_.empty())
                    return nullptr;
                pos_ = 0;
                auto node = parseOr();
                if (!node || pos_ != tokens_.size()) {
                    return nullptr;
                }
                return node;
            }

          private:
            struct Token {
                enum class Type { LParen, RParen, And, Or, Not, OneOf, AllOf, Word };
                Type type = Type::Word;
                std::string text;
            };

            void tokenize() {
                std::vector<std::string> raw;
                size_t i = 0;
                while (i < expr_.size()) {
                    if (std::isspace(static_cast<unsigned char>(expr_[i]))) {
                        ++i;
                        continue;
                    }
                    if (expr_[i] == '(' || expr_[i] == ')') {
                        raw.emplace_back(1, expr_[i]);
                        ++i;
                        continue;
                    }
                    const size_t start = i;
                    while (i < expr_.size() && !std::isspace(static_cast<unsigned char>(expr_[i])) && expr_[i] != '(' &&
                           expr_[i] != ')') {
                        ++i;
                    }
                    raw.emplace_back(expr_.substr(start, i - start));
                }

                for (size_t idx = 0; idx < raw.size(); ++idx) {
                    const std::string &w = raw[idx];
                    const std::string low = toLower(w);
                    if (w == "(") {
                        tokens_.push_back({Token::Type::LParen, w});
                    } else if (w == ")") {
                        tokens_.push_back({Token::Type::RParen, w});
                    } else if (low == "and") {
                        tokens_.push_back({Token::Type::And, w});
                    } else if (low == "or") {
                        tokens_.push_back({Token::Type::Or, w});
                    } else if (low == "not") {
                        tokens_.push_back({Token::Type::Not, w});
                    } else if ((low == "1" || low == "all") && idx + 2 < raw.size() && toLower(raw[idx + 1]) == "of") {
                        const Token::Type t = (low == "1") ? Token::Type::OneOf : Token::Type::AllOf;
                        tokens_.push_back({t, raw[idx + 2]});
                        idx += 2;
                    } else {
                        tokens_.push_back({Token::Type::Word, w});
                    }
                }
            }

            std::unique_ptr<SigmaCondNode> parseOr() {
                auto lhs = parseAnd();
                if (!lhs)
                    return nullptr;
                while (pos_ < tokens_.size() && tokens_[pos_].type == Token::Type::Or) {
                    ++pos_;
                    auto rhs = parseAnd();
                    if (!rhs)
                        return nullptr;
                    auto node = std::make_unique<SigmaCondNode>();
                    node->kind = SigmaCondNode::Kind::Or;
                    node->left = std::move(lhs);
                    node->right = std::move(rhs);
                    lhs = std::move(node);
                }
                return lhs;
            }

            std::unique_ptr<SigmaCondNode> parseAnd() {
                auto lhs = parseNot();
                if (!lhs)
                    return nullptr;
                while (pos_ < tokens_.size() && tokens_[pos_].type == Token::Type::And) {
                    ++pos_;
                    auto rhs = parseNot();
                    if (!rhs)
                        return nullptr;
                    auto node = std::make_unique<SigmaCondNode>();
                    node->kind = SigmaCondNode::Kind::And;
                    node->left = std::move(lhs);
                    node->right = std::move(rhs);
                    lhs = std::move(node);
                }
                return lhs;
            }

            std::unique_ptr<SigmaCondNode> parseNot() {
                if (pos_ < tokens_.size() && tokens_[pos_].type == Token::Type::Not) {
                    ++pos_;
                    auto sub = parseNot();
                    if (!sub)
                        return nullptr;
                    auto node = std::make_unique<SigmaCondNode>();
                    node->kind = SigmaCondNode::Kind::Not;
                    node->left = std::move(sub);
                    return node;
                }
                return parsePrimary();
            }

            std::unique_ptr<SigmaCondNode> parsePrimary() {
                if (pos_ >= tokens_.size())
                    return nullptr;
                const Token &tok = tokens_[pos_];
                if (tok.type == Token::Type::LParen) {
                    ++pos_;
                    auto inner = parseOr();
                    if (!inner || pos_ >= tokens_.size() || tokens_[pos_].type != Token::Type::RParen) {
                        return nullptr;
                    }
                    ++pos_;
                    return inner;
                }
                if (tok.type == Token::Type::OneOf || tok.type == Token::Type::AllOf) {
                    ++pos_;
                    auto node = std::make_unique<SigmaCondNode>();
                    node->kind =
                        (tok.type == Token::Type::OneOf) ? SigmaCondNode::Kind::OneOf : SigmaCondNode::Kind::AllOf;
                    node->target = tok.text;
                    return node;
                }
                if (tok.type == Token::Type::Word) {
                    ++pos_;
                    auto node = std::make_unique<SigmaCondNode>();
                    node->kind = SigmaCondNode::Kind::Ident;
                    node->target = tok.text;
                    return node;
                }
                return nullptr;
            }

            std::string_view expr_;
            std::vector<Token> tokens_;
            size_t pos_ = 0;
        };

        bool evalSigmaCondNode(const SigmaCondNode &node, const DatasetRule &rule,
                               const std::vector<std::string> &indicators) {
            switch (node.kind) {
            case SigmaCondNode::Kind::Ident: {
                return evalRuleSelection(rule, node.target, indicators);
            }
            case SigmaCondNode::Kind::Not:
                return node.left ? !evalSigmaCondNode(*node.left, rule, indicators) : false;
            case SigmaCondNode::Kind::And:
                return node.left && node.right && evalSigmaCondNode(*node.left, rule, indicators) &&
                       evalSigmaCondNode(*node.right, rule, indicators);
            case SigmaCondNode::Kind::Or:
                return (node.left && evalSigmaCondNode(*node.left, rule, indicators)) ||
                       (node.right && evalSigmaCondNode(*node.right, rule, indicators));
            case SigmaCondNode::Kind::OneOf:
            case SigmaCondNode::Kind::AllOf: {
                const bool is_all = (node.kind == SigmaCondNode::Kind::AllOf);
                const bool is_them = (toLower(node.target) == "them");
                size_t matched_groups = 0;
                size_t satisfied_groups = 0;
                for (const auto &[sel_name, patterns] : rule.selections) {
                    (void)patterns;
                    if (!is_them && !matchWildcardInsensitive(node.target, sel_name)) {
                        continue;
                    }
                    ++matched_groups;
                    if (evalRuleSelection(rule, sel_name, indicators)) {
                        ++satisfied_groups;
                        if (!is_all)
                            return true;
                    } else if (is_all) {
                        return false;
                    }
                }
                if (matched_groups == 0)
                    return false;
                return is_all ? (satisfied_groups == matched_groups) : (satisfied_groups > 0);
            }
            }
            return false;
        }


        bool hasSigmaAllModifier(std::string_view field_key) {
            const size_t pipe = field_key.find('|');
            if (pipe == std::string_view::npos)
                return false;
            const std::string mods = toLower(field_key.substr(pipe + 1));
            return mods == "all" || mods.rfind("all|", 0) == 0 || mods.find("|all") != std::string::npos;
        }

        SigmaModifier parseSigmaFieldModifiers(std::string_view field_key) {
            const size_t pipe = field_key.find('|');
            if (pipe == std::string_view::npos)
                return SigmaModifier::None;
            const std::string mods = toLower(field_key.substr(pipe + 1));
            if (mods == "re" || mods.rfind("re|", 0) == 0 || mods.find("|re") != std::string::npos) {
                return SigmaModifier::Regex;
            }
            if (mods.find("contains") != std::string::npos) {
                return SigmaModifier::Contains;
            }
            if (mods.find("startswith") != std::string::npos) {
                return SigmaModifier::StartsWith;
            }
            if (mods.find("endswith") != std::string::npos) {
                return SigmaModifier::EndsWith;
            }
            return SigmaModifier::None;
        }

        std::string applySigmaModifier(std::string val, SigmaModifier mod) {
            if (val.empty())
                return val;
            switch (mod) {
            case SigmaModifier::Regex:
                return std::string(kRegexPrefix) + val;
            case SigmaModifier::Contains:
                if (val.front() != '*')
                    val.insert(val.begin(), '*');
                if (val.back() != '*')
                    val.push_back('*');
                return val;
            case SigmaModifier::StartsWith:
                if (val.back() != '*')
                    val.push_back('*');
                return val;
            case SigmaModifier::EndsWith:
                if (val.front() != '*')
                    val.insert(val.begin(), '*');
                return val;
            case SigmaModifier::None:
                return val;
            }
            return val;
        }

        bool isCleanApiSymbol(std::string_view sym) {
            if (sym.empty() || sym.rfind(kRegexPrefix, 0) == 0)
                return false;
            for (char ch : sym) {
                if (ch == '*' || ch == '?' || ch == '/' || ch == '\\' || std::isspace(static_cast<unsigned char>(ch))) {
                    return false;
                }
            }
            return true;
        }

        bool hasRegexMetacharacters(std::string_view sv) {
            for (const char ch : sv) {
                switch (ch) {
                case '\\':
                case '.':
                case '*':
                case '+':
                case '?':
                case '(':
                case ')':
                case '[':
                case ']':
                case '{':
                case '}':
                case '|':
                case '^':
                case '$':
                    return true;
                default:
                    break;
                }
            }
            return false;
        }

        std::string_view extractStaticLiteralCore(std::string_view pattern) {
            if (pattern.empty())
                return {};
            if (pattern.rfind(kRegexPrefix, 0) == 0) {
                const std::string_view raw_re = pattern.substr(kRegexPrefix.size());
                if (raw_re.size() >= 4 && !hasRegexMetacharacters(raw_re)) {
                    return raw_re;
                }
                return {};
            }

            std::string_view best;
            size_t i = 0;
            while (i < pattern.size()) {
                while (i < pattern.size() && (pattern[i] == '*' || pattern[i] == '?')) {
                    ++i;
                }
                const size_t start = i;
                while (i < pattern.size() && pattern[i] != '*' && pattern[i] != '?') {
                    ++i;
                }
                if (i - start > best.size()) {
                    best = pattern.substr(start, i - start);
                }
            }
            return best.size() >= 4 ? best : std::string_view{};
        }


    std::unique_ptr<SigmaCondNode> parseSigmaCondition(std::string_view cond) {
        SigmaConditionParser parser(cond);
        return parser.parse();
    }

} // namespace traceql::dataset_detail
