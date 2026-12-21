#include "test_helpers.h"
#include "traceql_analysis/behavior_classifier.h"
#include "traceql_analysis/taint_tracker.h"
#include "traceql_patterns/behavior_rule_emitter.h"

#include <gtest/gtest.h>
#include <string>
#include <vector>

namespace traceql::test {

    TEST(BehaviorClassifierTest, ClassifiesDynamicResolutionPatterns) {
        // 2-arg resolver: (void*, const char*) -> void*
        BehaviorFeatures resolver_sig;
        resolver_sig.call_kind = "direct";
        resolver_sig.return_type = "void*";
        resolver_sig.param_types = {"void*", "const char*"};
        const auto resolver_res = BehaviorClassifier::classify(resolver_sig);
        EXPECT_EQ(resolver_res.primary_category, BehaviorCategory::DynamicResolution);
        EXPECT_TRUE(hasTag(resolver_res.tags, "dynamic_symbol_lookup"));
        EXPECT_TRUE(hasTag(resolver_res.tags, "iat_evasion"));
        EXPECT_GE(resolver_res.risk_score, 68u);

        // Function pointer cast
        BehaviorFeatures fn_cast;
        fn_cast.call_kind = "fn_ptr_cast";
        const auto cast_res = BehaviorClassifier::classify(fn_cast);
        EXPECT_EQ(cast_res.primary_category, BehaviorCategory::DynamicResolution);
        EXPECT_TRUE(hasTag(cast_res.tags, "fn_ptr_cast"));
        EXPECT_TRUE(hasTag(cast_res.tags, "dynamic_resolution"));

        // Segment register PEB/TEB access (gs: / fs:)
        BehaviorFeatures gs_access;
        gs_access.target_os = TargetOS::Windows;
        gs_access.call_kind = "inline_asm";
        gs_access.asm_text = "mov rax, gs:[0x60]";
        const auto gs_res = BehaviorClassifier::classify(gs_access);
        EXPECT_EQ(gs_res.primary_category, BehaviorCategory::DynamicResolution);
        EXPECT_TRUE(hasTag(gs_res.tags, "peb_teb_access"));
        EXPECT_TRUE(hasTag(gs_res.tags, "iat_evasion"));

        BehaviorFeatures fs_access;
        fs_access.target_os = TargetOS::Windows;
        fs_access.call_kind = "inline_asm";
        fs_access.asm_text = "mov eax, fs:[0x30]";
        const auto fs_res = BehaviorClassifier::classify(fs_access);
        EXPECT_EQ(fs_res.primary_category, BehaviorCategory::DynamicResolution);
        EXPECT_TRUE(hasTag(fs_res.tags, "peb_teb_access"));
    }

    TEST(BehaviorClassifierTest, ClassifiesMemoryAllocationAndProtectionWithRwxMasks) {
        // Virtual allocation with Windows RWX constant 0x40
        BehaviorFeatures win_alloc;
        win_alloc.target_os = TargetOS::Windows;
        win_alloc.call_kind = "direct";
        win_alloc.return_type = "void*";
        win_alloc.param_types = {"void*", "size_t", "DWORD", "DWORD"};
        win_alloc.numeric_constants = {0x3000ULL, 0x40ULL};
        const auto alloc_res = BehaviorClassifier::classify(win_alloc);
        EXPECT_EQ(alloc_res.primary_category, BehaviorCategory::MemoryAllocation);
        EXPECT_TRUE(hasTag(alloc_res.tags, "virtual_memory_allocation"));
        EXPECT_TRUE(hasTag(alloc_res.tags, "rwx_violation"));
        EXPECT_GE(alloc_res.risk_score, 86u);

        // POSIX memory protection: (void*, size_t, int) -> int with PROT_WRITE|PROT_EXEC (0x06)
        BehaviorFeatures posix_prot;
        posix_prot.target_os = TargetOS::Linux;
        posix_prot.call_kind = "direct";
        posix_prot.return_type = "int";
        posix_prot.param_types = {"void*", "size_t", "int"};
        posix_prot.numeric_constants = {0x06ULL};
        const auto prot_res = BehaviorClassifier::classify(posix_prot);
        EXPECT_EQ(prot_res.primary_category, BehaviorCategory::MemoryProtection);
        EXPECT_TRUE(hasTag(prot_res.tags, "memory_protection"));
        EXPECT_TRUE(hasTag(prot_res.tags, "rwx_violation"));
        EXPECT_TRUE(hasTag(prot_res.tags, "wx_violation"));
        EXPECT_GE(prot_res.risk_score, 86u);
    }

    TEST(BehaviorClassifierTest, ClassifiesDirectSyscallsAcrossArchitectures) {
        BehaviorFeatures x64_syscall;
        x64_syscall.target_os = TargetOS::Linux;
        x64_syscall.call_kind = "inline_asm";
        x64_syscall.asm_text = "syscall";
        const auto x64_res = BehaviorClassifier::classify(x64_syscall);
        EXPECT_EQ(x64_res.primary_category, BehaviorCategory::DirectSyscall);
        EXPECT_TRUE(hasTag(x64_res.tags, "direct_syscall"));
        EXPECT_TRUE(hasTag(x64_res.tags, "x86_64_syscall"));
        EXPECT_GE(x64_res.risk_score, 88u);

        BehaviorFeatures arm_svc;
        arm_svc.target_os = TargetOS::Android;
        arm_svc.call_kind = "inline_asm";
        arm_svc.asm_text = "svc #0";
        const auto arm_res = BehaviorClassifier::classify(arm_svc);
        EXPECT_EQ(arm_res.primary_category, BehaviorCategory::DirectSyscall);
        EXPECT_TRUE(hasTag(arm_res.tags, "arm_svc_syscall"));
        EXPECT_GE(arm_res.risk_score, 90u);

        BehaviorFeatures x86_int;
        x86_int.target_os = TargetOS::Linux;
        x86_int.call_kind = "inline_asm";
        x86_int.asm_text = "int 0x80";
        const auto int_res = BehaviorClassifier::classify(x86_int);
        EXPECT_EQ(int_res.primary_category, BehaviorCategory::DirectSyscall);
        EXPECT_TRUE(hasTag(int_res.tags, "x86_int_syscall"));
    }

    TEST(BehaviorClassifierTest, ClassifiesAntiDebugObfuscatedIndirectAndBenign) {
        // AntiDebugOrTiming via rdtsc
        BehaviorFeatures rdtsc;
        rdtsc.call_kind = "inline_asm";
        rdtsc.asm_text = "rdtsc";
        const auto rdtsc_res = BehaviorClassifier::classify(rdtsc);
        EXPECT_EQ(rdtsc_res.primary_category, BehaviorCategory::AntiDebugOrTiming);
        EXPECT_TRUE(hasTag(rdtsc_res.tags, "rdtsc_timing"));
        EXPECT_TRUE(hasTag(rdtsc_res.tags, "anti_debug"));

        // ObfuscatedPayload: high-entropy literal + XOR decoding loop
        BehaviorFeatures obf;
        obf.call_kind = "direct";
        obf.return_type = "void";
        obf.param_types = {"uint8_t*", "size_t"};
        obf.has_high_entropy_literal = true;
        obf.max_arg_entropy = 6.9;
        obf.has_bitwise_xor_loop = true;
        const auto obf_res = BehaviorClassifier::classify(obf);
        EXPECT_EQ(obf_res.primary_category, BehaviorCategory::ObfuscatedPayload);
        EXPECT_TRUE(hasTag(obf_res.tags, "xor_decoding_loop"));
        EXPECT_TRUE(hasTag(obf_res.tags, "high_entropy_literal"));
        EXPECT_TRUE(hasTag(obf_res.tags, "encrypted_or_packed_blob"));
        EXPECT_GE(obf_res.risk_score, 80u);

        // IndirectCall with resolved_from_symbol
        BehaviorFeatures indirect;
        indirect.call_kind = "indirect";
        indirect.return_type = "int";
        indirect.resolved_from_symbol = true;
        const auto ind_res = BehaviorClassifier::classify(indirect);
        EXPECT_EQ(ind_res.primary_category, BehaviorCategory::IndirectCall);
        EXPECT_TRUE(hasTag(ind_res.tags, "indirect_call"));
        EXPECT_TRUE(hasTag(ind_res.tags, "resolved_symbol_invocation"));
        EXPECT_GE(ind_res.risk_score, 70u);

        // Benign normal call
        BehaviorFeatures benign;
        benign.call_kind = "direct";
        benign.return_type = "double";
        benign.param_types = {"double"};
        benign.is_system_header = true;
        const auto benign_res = BehaviorClassifier::classify(benign);
        EXPECT_EQ(benign_res.primary_category, BehaviorCategory::Benign);
        EXPECT_EQ(benign_res.risk_score, 0u);
    }

    TEST(BehaviorClassifierTest, AvoidsFalsePositivesOnStandardCppPatterns) {
        // snprintf(char*, size_t, const char*, ...) -> int
        BehaviorFeatures snprintf_feat;
        snprintf_feat.call_kind = "direct";
        snprintf_feat.return_type = "int";
        snprintf_feat.param_types = {"char*", "size_t", "const char*"};
        snprintf_feat.is_variadic = true;
        snprintf_feat.is_system_header = true;
        const auto snprintf_res = BehaviorClassifier::classify(snprintf_feat);
        EXPECT_EQ(snprintf_res.primary_category, BehaviorCategory::Benign);
        EXPECT_EQ(snprintf_res.risk_score, 0u);

        // memcpy(void*, const void*, size_t) -> void*
        BehaviorFeatures memcpy_feat;
        memcpy_feat.call_kind = "direct";
        memcpy_feat.return_type = "void*";
        memcpy_feat.param_types = {"void*", "const void*", "size_t"};
        memcpy_feat.is_system_header = true;
        const auto memcpy_res = BehaviorClassifier::classify(memcpy_feat);
        EXPECT_EQ(memcpy_res.primary_category, BehaviorCategory::Benign);
        EXPECT_EQ(memcpy_res.risk_score, 0u);

        // qsort(void*, size_t, size_t, int(*)(const void*, const void*)) -> void
        BehaviorFeatures qsort_feat;
        qsort_feat.call_kind = "direct";
        qsort_feat.return_type = "void";
        qsort_feat.param_types = {"void*", "size_t", "size_t", "int (*)(const void*, const void*)"};
        qsort_feat.is_system_header = true;
        const auto qsort_res = BehaviorClassifier::classify(qsort_feat);
        EXPECT_EQ(qsort_res.primary_category, BehaviorCategory::Benign);
        EXPECT_EQ(qsort_res.risk_score, 0u);

        // operator new: low-risk heap allocation (below default risk threshold 40)
        BehaviorFeatures op_new;
        op_new.call_kind = "new";
        op_new.return_type = "void*";
        op_new.param_types = {"size_t"};
        op_new.is_system_header = true;
        const auto new_res = BehaviorClassifier::classify(op_new);
        EXPECT_EQ(new_res.primary_category, BehaviorCategory::MemoryAllocation);
        EXPECT_LT(new_res.risk_score, 40u);

        // lseek(int, off_t, int) with SEEK_END (2) must not false-positive as socket()
        BehaviorFeatures lseek_feat;
        lseek_feat.call_kind = "direct";
        lseek_feat.return_type = "off_t";
        lseek_feat.param_types = {"int", "off_t", "int"};
        lseek_feat.numeric_constants = {0ULL, 2ULL};
        lseek_feat.is_system_header = true;
        const auto lseek_res = BehaviorClassifier::classify(lseek_feat);
        EXPECT_EQ(lseek_res.primary_category, BehaviorCategory::Benign);

        // Real socket(AF_INET=2, SOCK_STREAM=1, 0) still detected
        BehaviorFeatures socket_feat;
        socket_feat.call_kind = "direct";
        socket_feat.return_type = "int";
        socket_feat.param_types = {"int", "int", "int"};
        socket_feat.numeric_constants = {2ULL, 1ULL, 0ULL};
        socket_feat.is_system_header = true;
        const auto socket_res = BehaviorClassifier::classify(socket_feat);
        EXPECT_EQ(socket_res.primary_category, BehaviorCategory::NetworkOrIPC);
        EXPECT_TRUE(hasTag(socket_res.tags, "socket_creation"));

        // Cast from nullptr_t to function pointer is benign
        BehaviorFeatures null_cast;
        null_cast.call_kind = "fn_ptr_cast";
        null_cast.param_types = {"std::nullptr_t"};
        const auto null_cast_res = BehaviorClassifier::classify(null_cast);
        EXPECT_EQ(null_cast_res.primary_category, BehaviorCategory::Benign);
    }

    // ===========================================================================
    // 3. HeaderClassifierTest (TargetOS & Cross-Platform Detection)
    // ===========================================================================


    TEST(BehaviorClassifierTest, ClassifiesApiHashingAndCryptoConstants) {
        // Standalone crc32_poly without loop or pointer indirection stays Benign (no false positive).
        BehaviorFeatures standalone;
        standalone.target_os = TargetOS::Linux;
        standalone.call_kind = "direct";
        standalone.caller_function = "computeChecksum";
        standalone.has_crypto_or_hash_constant = true;
        standalone.crypto_hash_tags = {"crc32_poly"};
        standalone.inside_loop = false;
        standalone.pointer_indirection_depth = 0;

        const auto standalone_res = BehaviorClassifier::classify(standalone);
        EXPECT_EQ(standalone_res.primary_category, BehaviorCategory::Benign);
        EXPECT_EQ(standalone_res.risk_score, 20u);
        EXPECT_TRUE(hasTag(standalone_res.tags, "crc32_poly"));

        // ror13_hash / fnv1a_hash inside a loop with pointer indirection classifies as DynamicResolution.
        BehaviorFeatures api_hash;
        api_hash.target_os = TargetOS::Windows;
        api_hash.call_kind = "direct";
        api_hash.caller_function = "resolveExportByHash";
        api_hash.has_crypto_or_hash_constant = true;
        api_hash.crypto_hash_tags = {"ror13_hash", "fnv1a_hash"};
        api_hash.inside_loop = true;
        api_hash.pointer_indirection_depth = 1;

        const auto hash_res = BehaviorClassifier::classify(api_hash);
        EXPECT_EQ(hash_res.primary_category, BehaviorCategory::DynamicResolution);
        EXPECT_GE(hash_res.risk_score, 68u);
        EXPECT_TRUE(hasTag(hash_res.tags, "api_hashing"));
        EXPECT_TRUE(hasTag(hash_res.tags, "ror13_hash"));
        EXPECT_TRUE(hasTag(hash_res.tags, "fnv1a_hash"));

        BehaviorCallObservation obs;
        obs.caller = "resolveExportByHash";
        obs.symbol = "walkExportTable";
        obs.kind = "direct";
        obs.behavior_category = getBehaviorCategoryName(hash_res.primary_category);
        obs.behavior_tags = hash_res.tags;
        obs.risk_score = hash_res.risk_score;
        obs.file = "resolver.cpp";
        obs.line = 27;
        obs.column = 5;

        const auto findings = BehaviorRuleEmitter::analyzeFindings({obs}, {}, "windows", 40, 6.8);
        bool saw_hash_rule = false;
        for (const auto &f : findings) {
            if (f.rule_id == "security/api-hash-obfuscation") {
                saw_hash_rule = true;
                break;
            }
        }
        EXPECT_TRUE(saw_hash_rule);
    }

    TEST(BehaviorClassifierTest, EscalatesRiskForAutoInitEntrypoints) {
        BehaviorFeatures base_features;
        base_features.target_os = TargetOS::Linux;
        base_features.call_kind = "indirect";
        base_features.resolved_from_symbol = true;
        base_features.caller_function = "normalHelper";

        const auto base_res = BehaviorClassifier::classify(base_features);
        ASSERT_NE(base_res.primary_category, BehaviorCategory::Benign);

        BehaviorFeatures auto_init_features = base_features;
        auto_init_features.caller_function = "earlyInitHook";
        auto_init_features.is_auto_init_entrypoint = true;
        auto_init_features.entrypoint_kind = "constructor";

        const auto init_res = BehaviorClassifier::classify(auto_init_features);
        EXPECT_GT(init_res.risk_score, base_res.risk_score);
        EXPECT_TRUE(hasTag(init_res.tags, "auto_init_entrypoint"));
        EXPECT_TRUE(hasTag(init_res.tags, "constructor"));
    }


    TEST(TaintTrackerTest, TracksAliasesAndExecFlow) {
        TaintTracker tracker;
        const uintptr_t buf = 0x1001;
        const uintptr_t blob = 0x1002;
        const uintptr_t alias = 0x1003;

        tracker.addTaint(buf, TaintKind::MemoryAlloc, "VirtualAlloc");
        tracker.addTaint(blob, TaintKind::HighEntropyBlob, "encoded_payload");
        tracker.propagateBinary(buf, buf, blob, "memcpy_payload");
        tracker.assignAlias(alias, buf, "alias_ptr");

        EXPECT_TRUE(tracker.hasTaint(alias, TaintKind::MemoryAlloc));
        EXPECT_TRUE(tracker.hasTaint(alias, TaintKind::HighEntropyBlob));
        EXPECT_FALSE(tracker.hasTaintedExecFlow(alias));

        tracker.addTaint(alias, TaintKind::ExecProtect, "VirtualProtect");
        EXPECT_TRUE(tracker.hasTaintedExecFlow(alias));
        EXPECT_TRUE(tracker.hasTaint(alias, TaintKind::ExecProtect));
    }

    TEST(BehaviorClassifierTest, ClassifiesStackStringsCffAndTaintedExecFlow) {
        // 1. Stack string obfuscation inside loop -> "stack_string_obfuscation" and elevated risk.
        BehaviorFeatures stack_base;
        stack_base.target_os = TargetOS::Windows;
        stack_base.call_kind = "direct";
        stack_base.inside_loop = true;
        const auto stack_base_res = BehaviorClassifier::classify(stack_base);

        BehaviorFeatures stack_features = stack_base;
        stack_features.has_stack_string = true;
        stack_features.reconstructed_stack_strings = {"VirtualAlloc"};
        const auto stack_res = BehaviorClassifier::classify(stack_features);
        EXPECT_TRUE(hasTag(stack_res.tags, "stack_string_obfuscation"));
        EXPECT_GT(stack_res.risk_score, stack_base_res.risk_score);
        EXPECT_GE(stack_res.risk_score, 55u);

        // 2. Control-flow flattening dispatcher paired with high-entropy literal -> "control_flow_flattening" and
        // elevated risk.
        BehaviorFeatures cff_base;
        cff_base.target_os = TargetOS::Linux;
        cff_base.call_kind = "direct";
        cff_base.has_high_entropy_literal = true;
        const auto cff_base_res = BehaviorClassifier::classify(cff_base);

        BehaviorFeatures cff_features = cff_base;
        cff_features.has_cff_dispatcher = true;
        const auto cff_res = BehaviorClassifier::classify(cff_features);
        EXPECT_TRUE(hasTag(cff_res.tags, "control_flow_flattening"));
        EXPECT_GT(cff_res.risk_score, cff_base_res.risk_score);
        EXPECT_GE(cff_res.risk_score, 62u);

        // 3. Tainted buffer-to-exec flow on MemoryProtection -> "tainted_buffer_exec_flow" and elevated risk.
        BehaviorFeatures prot_base;
        prot_base.target_os = TargetOS::Linux;
        prot_base.call_kind = "direct";
        prot_base.return_type = "int";
        prot_base.param_types = {"void*", "size_t", "int"};
        prot_base.numeric_constants = {0x05ULL}; // PROT_READ | PROT_EXEC
        const auto prot_base_res = BehaviorClassifier::classify(prot_base);
        ASSERT_EQ(prot_base_res.primary_category, BehaviorCategory::MemoryProtection);

        BehaviorFeatures prot_tainted = prot_base;
        prot_tainted.has_tainted_exec_flow = true;
        const auto prot_tainted_res = BehaviorClassifier::classify(prot_tainted);
        EXPECT_EQ(prot_tainted_res.primary_category, BehaviorCategory::MemoryProtection);
        EXPECT_TRUE(hasTag(prot_tainted_res.tags, "tainted_buffer_exec_flow"));
        EXPECT_GT(prot_tainted_res.risk_score, prot_base_res.risk_score);
    }


} // namespace traceql::test
