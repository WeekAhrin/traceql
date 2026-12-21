#include "traceql_analysis/behavior_classifier_internal.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <string>
#include <string_view>
#include <vector>

namespace traceql::classifier_detail {

        std::string toLowerAscii(std::string_view sv) {
            std::string out;
            out.reserve(sv.size());
            for (const unsigned char ch : sv) {
                out.push_back(static_cast<char>(std::tolower(ch)));
            }
            return out;
        }

        std::string normalizeType(std::string_view ty) {
            std::string out;
            out.reserve(ty.size());
            bool last_space = true;
            for (const unsigned char ch : ty) {
                if (std::isspace(ch) != 0) {
                    if (!last_space) {
                        out.push_back(' ');
                        last_space = true;
                    }
                    continue;
                }
                if (ch == '*' || ch == '&') {
                    if (!out.empty() && out.back() == ' ') {
                        out.pop_back();
                    }
                    out.push_back(static_cast<char>(ch));
                    last_space = false;
                    continue;
                }
                out.push_back(static_cast<char>(std::tolower(ch)));
                last_space = false;
            }
            if (!out.empty() && out.back() == ' ') {
                out.pop_back();
            }
            return out;
        }

        bool isFunctionPointerType(std::string_view raw_ty) {
            const std::string ty = normalizeType(raw_ty);
            return ty.find("(*)") != std::string::npos || ty.find("(*") != std::string::npos || ty == "farproc" ||
                   ty == "proc";
        }

        bool isVoidPointer(std::string_view raw_ty) {
            const std::string ty = normalizeType(raw_ty);
            return ty == "void*" || ty == "const void*" || ty == "lpvoid" || ty == "lpcvoid" || ty == "pvoid";
        }

        bool isOpaqueHandleType(std::string_view raw_ty) {
            const std::string ty = normalizeType(raw_ty);
            return isVoidPointer(ty) || ty == "handle" || ty == "hmodule" || ty == "hinstance" || ty == "uintptr_t" ||
                   ty == "intptr_t" || ty == "jnienv*" || ty == "jclass";
        }

        bool isCStringType(std::string_view raw_ty) {
            const std::string ty = normalizeType(raw_ty);
            return ty == "const char*" || ty == "char*" || ty == "const wchar_t*" || ty == "wchar_t*" ||
                   ty == "lpcstr" || ty == "lpstr" || ty == "lpcwstr" || ty == "lpwstr";
        }

        bool isIntegerOrSizeType(std::string_view raw_ty) {
            const std::string ty = normalizeType(raw_ty);
            return ty == "int" || ty == "unsigned" || ty == "unsigned int" || ty == "uint32_t" || ty == "int32_t" ||
                   ty == "long" || ty == "unsigned long" || ty == "size_t" || ty == "ssize_t" || ty == "dword" ||
                   ty == "ulong" || ty == "bool" || ty == "jint" || ty == "off_t" || ty == "uint64_t" ||
                   ty == "int64_t" || ty == "socklen_t" || ty == "pid_t";
        }

        bool isSizeType(std::string_view raw_ty) {
            const std::string ty = normalizeType(raw_ty);
            return ty == "size_t" || ty == "unsigned long" || ty == "unsigned long long" || ty == "uint64_t" ||
                   ty == "uint32_t" || ty == "unsigned int" || ty == "unsigned";
        }

        bool isOutPointerType(std::string_view raw_ty) {
            const std::string ty = normalizeType(raw_ty);
            return ty == "dword*" || ty == "pdword" || ty == "uint32_t*" || ty == "unsigned long*" ||
                   ty == "unsigned int*" || ty == "int*" || ty == "size_t*" || ty == "pbool" || ty == "bool*";
        }

        bool isFilePointerType(std::string_view raw_ty) {
            const std::string ty = normalizeType(raw_ty);
            return ty == "file*" || ty == "struct _io_file*";
        }

        bool isRegistryHandleType(std::string_view raw_ty) {
            const std::string ty = normalizeType(raw_ty);
            return ty == "hkey" || ty == "phkey" || ty == "hkey*";
        }

        bool isWordBoundaryChar(char ch) {
            return std::isalnum(static_cast<unsigned char>(ch)) != 0 || ch == '_';
        }

        bool containsAsmToken(std::string_view asm_lower, std::string_view token) {
            size_t pos = 0;
            while ((pos = asm_lower.find(token, pos)) != std::string_view::npos) {
                const bool left_ok = (pos == 0) || !isWordBoundaryChar(asm_lower[pos - 1]);
                const size_t end = pos + token.size();
                const bool right_ok = (end >= asm_lower.size()) || !isWordBoundaryChar(asm_lower[end]);
                if (left_ok && right_ok) {
                    return true;
                }
                pos += token.size();
            }
            return false;
        }

        bool containsSegmentRegister(std::string_view asm_lower, std::string_view seg) {
            const std::string colon_seg = std::string(seg) + ":";
            return asm_lower.find(colon_seg) != std::string_view::npos;
        }

        bool hasConstant(const BehaviorFeatures &features, uint64_t value) {
            return std::find(features.numeric_constants.begin(), features.numeric_constants.end(), value) !=
                   features.numeric_constants.end();
        }

        bool hasAnyConstant(const BehaviorFeatures &features, std::initializer_list<uint64_t> values) {
            for (const uint64_t v : values) {
                if (hasConstant(features, v)) {
                    return true;
                }
            }
            return false;
        }

        void addTag(std::vector<std::string> &tags, std::string_view tag) {
            for (const auto &existing : tags) {
                if (existing == tag) {
                    return;
                }
            }
            tags.emplace_back(tag);
        }

        double computeEffectiveMaxEntropy(const BehaviorFeatures &features) {
            double max_ent = features.max_arg_entropy;
            for (const double ent : features.arg_entropies) {
                max_ent = std::max(max_ent, ent);
            }
            return max_ent;
        }

        bool startsWithAny(std::string_view s, std::initializer_list<std::string_view> prefixes) {
            for (const auto prefix : prefixes) {
                if (s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix) {
                    return true;
                }
            }
            return false;
        }

        bool hasRwxProtectionConstant(const BehaviorFeatures &features, TargetOS os) {
            const bool win_rwx = hasAnyConstant(features, {0x40ULL, 0x80ULL});
            const bool posix_rwx = hasAnyConstant(features, {0x06ULL, 0x07ULL});
            if (os == TargetOS::Windows) {
                return win_rwx;
            }
            if (os == TargetOS::Linux || os == TargetOS::Android || os == TargetOS::MacOS) {
                return posix_rwx;
            }
            return win_rwx || posix_rwx;
        }

        bool hasExecProtectionConstant(const BehaviorFeatures &features, TargetOS os) {
            const bool win_exec = hasAnyConstant(features, {0x10ULL, 0x20ULL, 0x40ULL, 0x80ULL});
            const bool posix_exec = hasAnyConstant(features, {0x04ULL, 0x05ULL, 0x06ULL, 0x07ULL});
            if (os == TargetOS::Windows) {
                return win_exec;
            }
            if (os == TargetOS::Linux || os == TargetOS::Android || os == TargetOS::MacOS) {
                return posix_exec;
            }
            return win_exec || posix_exec;
        }


} // namespace traceql::classifier_detail
