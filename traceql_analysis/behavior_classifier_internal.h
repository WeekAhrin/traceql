#pragma once

#include "traceql_analysis/behavior_classifier.h"

#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

namespace traceql::classifier_detail {

        struct PatternMatch {
            bool matched{false};
            BehaviorCategory category{BehaviorCategory::Benign};
            uint32_t base_risk{0};
            std::string reason;
        };


    std::string toLowerAscii(std::string_view sv);
    std::string normalizeType(std::string_view ty);
    bool isFunctionPointerType(std::string_view raw_ty);
    bool isVoidPointer(std::string_view raw_ty);
    bool isOpaqueHandleType(std::string_view raw_ty);
    bool isCStringType(std::string_view raw_ty);
    bool isIntegerOrSizeType(std::string_view raw_ty);
    bool isSizeType(std::string_view raw_ty);
    bool isOutPointerType(std::string_view raw_ty);
    bool isFilePointerType(std::string_view raw_ty);
    bool isRegistryHandleType(std::string_view raw_ty);
    bool isWordBoundaryChar(char ch);
    bool containsAsmToken(std::string_view asm_lower, std::string_view token);
    bool containsSegmentRegister(std::string_view asm_lower, std::string_view seg);
    bool hasConstant(const BehaviorFeatures &features, uint64_t value);
    bool hasAnyConstant(const BehaviorFeatures &features, std::initializer_list<uint64_t> values);
    void addTag(std::vector<std::string> &tags, std::string_view tag);
    double computeEffectiveMaxEntropy(const BehaviorFeatures &features);
    bool startsWithAny(std::string_view s, std::initializer_list<std::string_view> prefixes);
    bool hasRwxProtectionConstant(const BehaviorFeatures &features, TargetOS os);
    bool hasExecProtectionConstant(const BehaviorFeatures &features, TargetOS os);

    PatternMatch classifyInlineAsm(const BehaviorFeatures &features, std::vector<std::string> &tags);
    PatternMatch classifyDynamicResolution(const BehaviorFeatures &features, std::vector<std::string> &tags);
    PatternMatch classifyMemoryProtection(const BehaviorFeatures &features, std::vector<std::string> &tags);
    PatternMatch classifyMemoryAllocation(const BehaviorFeatures &features, std::vector<std::string> &tags);
    PatternMatch classifyProcessThreadOrDebug(const BehaviorFeatures &features, std::vector<std::string> &tags);
    PatternMatch classifyNetworkOrIPC(const BehaviorFeatures &features, std::vector<std::string> &tags);
    PatternMatch classifyFileOrRegistryIO(const BehaviorFeatures &features, std::vector<std::string> &tags);
    PatternMatch classifyObfuscatedPayload(const BehaviorFeatures &features, std::vector<std::string> &tags);

} // namespace traceql::classifier_detail
