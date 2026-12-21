#include "test_helpers.h"
#include "traceql_analysis/behavior_classifier.h"
#include "traceql_analysis/entropy_analyzer.h"
#include "traceql_base/binary_symbol_parser.h"
#include "traceql_base/header_classifier.h"
#include "traceql_base/remote_symbol_resolver.h"
#include "traceql_patterns/call_pattern.h"

#include <gtest/gtest.h>
#include <string>
#include <vector>

namespace traceql::test {

    TEST(HeaderClassifierTest, ExtractsPlatformAndModuleHintWithoutHardcodedLibs) {
        auto linux_math = classifyHeaderPath("/usr/include/math.h", TargetPlatform::Linux_Glibc);
        EXPECT_TRUE(linux_math.is_system_path);
        EXPECT_EQ(linux_math.platform, TargetPlatform::Linux_Glibc);
        EXPECT_EQ(linux_math.module_hint, "math.h");

        auto linux_x11 = classifyHeaderPath("/usr/include/X11/Xlib.h");
        EXPECT_TRUE(linux_x11.is_system_path);
        EXPECT_EQ(linux_x11.platform, TargetPlatform::Linux_Glibc);
        EXPECT_EQ(linux_x11.module_hint, "X11");

        auto linux_cxx = classifyHeaderPath("/usr/include/c++/16/bits/basic_string.h");
        EXPECT_TRUE(linux_cxx.is_system_path);
        EXPECT_EQ(linux_cxx.module_hint, "c++");

        auto android_log = classifyHeaderPath(
            "/opt/android-ndk/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/include/android/log.h");
        EXPECT_TRUE(android_log.is_system_path);
        EXPECT_EQ(android_log.platform, TargetPlatform::Android_Bionic);
        EXPECT_EQ(android_log.module_hint, "android");

        auto win_um =
            classifyHeaderPath("C:\\Program Files (x86)\\Windows Kits\\10\\Include\\10.0.22621.0\\um\\memoryapi.h");
        EXPECT_TRUE(win_um.is_system_path);
        EXPECT_EQ(win_um.platform, TargetPlatform::Windows_MSVC_UCRT);
        EXPECT_EQ(win_um.module_hint, "um");
    }

    TEST(BinarySymbolParserTest, DynamicallyParsesRealSharedObjectsWithoutHardcoding) {
        auto &reg = DynamicSymbolRegistry::instance();
        reg.clear();

        const std::string libz_path = "/usr/lib64/libz.so.1";
        if (std::filesystem::exists(libz_path)) {
            EXPECT_TRUE(reg.loadLibrary(libz_path));
            EXPECT_GT(reg.totalSymbolCount(), 50u);
            EXPECT_FALSE(reg.findLibraryForSymbol("deflate").empty());
            EXPECT_FALSE(reg.findLibraryForSymbol("inflate").empty());
            EXPECT_FALSE(reg.findLibraryForSymbol("crc32").empty());
        }

        reg.registerSymbol("custom_game_engine_init", "libgame.so");
        EXPECT_EQ(reg.findLibraryForSymbol("custom_game_engine_init"), "libgame.so");
    }

    TEST(RemoteSymbolResolverTest, ManifestFileAndUrlFormatting) {
        auto &resolver = RemoteSymbolResolver::instance();
        const std::string tmp_manifest = "/tmp/test_symbols.manifest";
        {
            std::ofstream out(tmp_manifest);
            out << "# Custom symbol manifest\n";
            out << "vkCreateInstance libvulkan.so.1\n";
            out << "curl_easy_init libcurl.so.4\n";
        }

        EXPECT_GT(resolver.loadManifestFile(tmp_manifest), 0u);
        EXPECT_EQ(resolver.lookup("vkCreateInstance"), "libvulkan.so.1");
        EXPECT_EQ(resolver.lookup("curl_easy_init"), "libcurl.so.4");

        std::string url = resolver.formatOnlineLookupUrl("some_rare_proprietary_func");
        EXPECT_NE(url.find("some_rare_proprietary_func"), std::string::npos);

        std::filesystem::remove(tmp_manifest);
    }

    TEST(CallPatternTest, FormatsSignatureCanonicalPatternAndBehaviorSequences) {
        CallPatternRecord rec;
        rec.caller_function = "computeAngle";
        rec.symbol = "sin";
        rec.mangled_symbol = "sin";
        rec.library = "libm.so.6";
        rec.category = "Math";
        rec.kind = "call";
        rec.return_type = "double";
        rec.param_types = {"double"};
        rec.arg_shapes = {"lit:double"};
        rec.all_args_constant = true;
        rec.source_file = "test.cpp";
        rec.line = 12;
        rec.column = 14;

        EXPECT_EQ(rec.formatSignature(), "double sin(double)");
        EXPECT_EQ(rec.formatCanonicalPattern(), "[libm.so.6] double sin(double) @ (lit:double)");

        CallPatternCollector collector;
        collector.add(rec);
        const auto seqs = collector.buildSequences();
        ASSERT_EQ(seqs.size(), 1u);
        EXPECT_EQ(seqs[0].caller_function, "computeAngle");
        ASSERT_EQ(seqs[0].call_patterns.size(), 1u);

        const std::string json = collector.toJson();
        EXPECT_NE(json.find("\"caller\": \"computeAngle\""), std::string::npos);
        EXPECT_NE(json.find("\"pattern\": \"[libm.so.6] double sin(double) @ (lit:double)\""), std::string::npos);
        EXPECT_NE(json.find("\"sequences\""), std::string::npos);
    }

    // ===========================================================================
    // 1. EntropyAnalyzerTest
    // ===========================================================================

    TEST(EntropyAnalyzerTest, ComputesShannonEntropyForRepeatingAndHighEntropyStrings) {
        EXPECT_DOUBLE_EQ(EntropyAnalyzer::computeShannonEntropy(""), 0.0);
        EXPECT_DOUBLE_EQ(EntropyAnalyzer::computeShannonEntropy("AAAAAAAAAAAAAAAAAAAAAAAAAAAA"), 0.0);

        const double low_ent = EntropyAnalyzer::computeShannonEntropy("aaaaabbbbb");
        EXPECT_NEAR(low_ent, 1.0, 1e-6);

        const std::string high_ent_str = "aB3$kL9!mZ7@qW2#xP8^vN4&cR6*tY1(uJ5)hF0_dG+sE-wQ=zX/nM<bV>cK?pL";
        const double high_ent = EntropyAnalyzer::computeShannonEntropy(high_ent_str);
        EXPECT_GT(high_ent, 5.5);
        EXPECT_LE(high_ent, 8.0);
    }

    TEST(EntropyAnalyzerTest, ComputesByteArrayEntropy) {
        EXPECT_DOUBLE_EQ(EntropyAnalyzer::computeByteEntropy(nullptr, 16), 0.0);

        std::array<uint8_t, 32> zeros{};
        EXPECT_DOUBLE_EQ(EntropyAnalyzer::computeByteEntropy(zeros.data(), zeros.size()), 0.0);

        std::array<uint8_t, 256> uniform{};
        for (size_t i = 0; i < uniform.size(); ++i) {
            uniform[i] = static_cast<uint8_t>(i);
        }
        EXPECT_NEAR(EntropyAnalyzer::computeByteEntropy(uniform.data(), uniform.size()), 8.0, 1e-6);
    }

    TEST(EntropyAnalyzerTest, ComputesSequenceEntropy) {
        EXPECT_DOUBLE_EQ(EntropyAnalyzer::computeSequenceEntropy({}), 0.0);
        EXPECT_DOUBLE_EQ(EntropyAnalyzer::computeSequenceEntropy({"sin", "sin", "sin"}), 0.0);

        const double diverse = EntropyAnalyzer::computeSequenceEntropy({"a", "b", "c", "d"});
        EXPECT_NEAR(diverse, 2.0, 1e-6);
    }

    TEST(EntropyAnalyzerTest, DetectsHighEntropyStringsAndBytesWithLengthGuards) {
        EXPECT_FALSE(EntropyAnalyzer::isHighEntropyString("aB3$kL9!mZ", 4.5, 12));
        EXPECT_FALSE(EntropyAnalyzer::isHighEntropyString("aaaaaaaaaaaaaaaaaaaa", 4.5, 12));
        // Pure printable ASCII (even 36 chars, ~5.1 bits/byte) must NOT trigger encrypted-blob detection.
        EXPECT_FALSE(EntropyAnalyzer::isHighEntropyString("aB3$kL9!mZ7@qW2#xP8^vN4&cR6*tY1(uJ5)"));

        // Real binary/packed buffer >= 32 bytes with non-printable bytes & high entropy triggers.
        std::array<uint8_t, 64> packed_bytes{};
        for (size_t i = 0; i < packed_bytes.size(); ++i) {
            packed_bytes[i] = static_cast<uint8_t>((i * 73u + 19u) & 0xFFu);
        }
        EXPECT_FALSE(EntropyAnalyzer::isHighEntropyBytes(nullptr, 32));
        EXPECT_FALSE(EntropyAnalyzer::isHighEntropyBytes(packed_bytes.data(), 8, 6.8, 32));
        EXPECT_TRUE(EntropyAnalyzer::isLikelyEncryptedOrPacked(packed_bytes.data(), packed_bytes.size(), 5.8, 32));

        std::array<uint8_t, 32> repeating{};
        repeating.fill(0xAA);
        EXPECT_FALSE(EntropyAnalyzer::isHighEntropyBytes(repeating.data(), repeating.size(), 6.8, 32));
    }

    TEST(EntropyAnalyzerTest, RejectsNormalAsciiAndEmbeddedBitmapAssets) {
        // Normal UI/graphics strings and embedded 5.7-bit/byte textures must score 0 (Benign).
        BehaviorFeatures ui_str;
        ui_str.call_kind = "direct";
        ui_str.return_type = "void";
        ui_str.param_types = {"const char*"};
        ui_str.string_literals = {"forma/resources/shaders/sdf_rounded_rect.frag"};
        ui_str.arg_entropies = {4.85};
        ui_str.max_arg_entropy = 4.85;
        const auto ui_res = BehaviorClassifier::classify(ui_str);
        EXPECT_EQ(ui_res.primary_category, BehaviorCategory::Benign);
        EXPECT_EQ(ui_res.risk_score, 0u);

        BehaviorFeatures bitmap_blob;
        bitmap_blob.call_kind = "high_entropy_bytes";
        bitmap_blob.return_type = "const unsigned char[1024]";
        bitmap_blob.arg_entropies = {5.70};
        bitmap_blob.max_arg_entropy = 5.70;
        const auto bmp_res = BehaviorClassifier::classify(bitmap_blob);
        EXPECT_EQ(bmp_res.primary_category, BehaviorCategory::Benign);
        EXPECT_EQ(bmp_res.risk_score, 0u);
    }

    TEST(EntropyAnalyzerTest, SummarizesLiteralAndSequenceEntropies) {
        const auto empty_report = EntropyAnalyzer::summarize({}, {}, 4.5);
        EXPECT_DOUBLE_EQ(empty_report.max_literal_entropy, 0.0);
        EXPECT_DOUBLE_EQ(empty_report.mean_literal_entropy, 0.0);
        EXPECT_DOUBLE_EQ(empty_report.sequence_entropy, 0.0);
        EXPECT_EQ(empty_report.high_entropy_blob_count, 0u);

        const auto report = EntropyAnalyzer::summarize({1.2, 5.1, 6.8}, {"alloc", "protect", "exec", "alloc"}, 4.5);
        EXPECT_DOUBLE_EQ(report.max_literal_entropy, 6.8);
        EXPECT_NEAR(report.mean_literal_entropy, (1.2 + 5.1 + 6.8) / 3.0, 1e-6);
        EXPECT_EQ(report.high_entropy_blob_count, 2u);
        EXPECT_NEAR(report.sequence_entropy, 1.5, 1e-6);
    }

    // ===========================================================================
    // 2. BehaviorClassifierTest
    // ===========================================================================


    TEST(HeaderClassifierTest, DetectsTargetOSForWindowsAndroidAndLinuxPaths) {
        const HeaderClassifier classifier;

        // Windows
        EXPECT_EQ(classifier.detectTargetOS(
                      "C:\\Program Files (x86)\\Windows Kits\\10\\Include\\10.0.22621.0\\ucrt\\stdio.h"),
                  TargetOS::Windows);
        EXPECT_EQ(classifier.detectTargetOS("/usr/x86_64-w64-mingw32/include/windows.h"), TargetOS::Windows);
        EXPECT_EQ(classifier.detectTargetOS("/sdk/ucrt/stdlib.h"), TargetOS::Windows);

        // Android
        EXPECT_EQ(classifier.detectTargetOS("/opt/android-ndk/sysroot/usr/include/android/log.h"), TargetOS::Android);
        EXPECT_EQ(classifier.detectTargetOS("/system/bionic/libc/include/unistd.h"), TargetOS::Android);
        EXPECT_EQ(classifier.detectTargetOS("/usr/aarch64-linux-android/include/stdio.h"), TargetOS::Android);

        // Linux
        EXPECT_EQ(classifier.detectTargetOS("/usr/include/x86_64-linux-gnu/sys/mman.h"), TargetOS::Linux);
        EXPECT_EQ(classifier.detectTargetOS("/opt/musl/include/unistd.h"), TargetOS::Linux);

        // Compiler triple overrides
        EXPECT_EQ(classifier.detectTargetOS("", "aarch64-linux-android"), TargetOS::Android);
        EXPECT_EQ(classifier.detectTargetOS("", "x86_64-pc-windows-msvc"), TargetOS::Windows);
        EXPECT_EQ(classifier.detectTargetOS("", "x86_64-linux-musl"), TargetOS::Linux);
    }

    // ===========================================================================
    // 4. BinarySymbolParserTest (ELF32/ELF64 & PE/COFF Import Libs)
    // ===========================================================================

    TEST(BinarySymbolParserTest, DetectsElf32Elf64AndCoffImportLibFormats) {
        const auto tmp_dir = std::filesystem::temp_directory_path() / "traceql_test_bins";
        std::filesystem::create_directories(tmp_dir);

        const auto elf32_path = tmp_dir / "libtest32.so";
        const auto elf64_path = tmp_dir / "libtest64.so";
        const auto coff_path = tmp_dir / "kernel32_test.lib";

        writeSyntheticElf<TestElf32Hdr, TestElf32Shdr, TestElf32Sym, TestElf32Dyn>(elf32_path, 1, "libtest32.so",
                                                                                   "elf32_exported_fn");
        writeSyntheticElf<TestElf64Hdr, TestElf64Shdr, TestElf64Sym, TestElf64Dyn>(elf64_path, 2, "libtest64.so",
                                                                                   "elf64_exported_fn");
        writeSyntheticCoffImportLib(coff_path, "VirtualProtect", "kernel32.dll");

        auto &reg = DynamicSymbolRegistry::instance();
        reg.clear();

        ASSERT_TRUE(reg.loadLibrary(elf32_path.string()));
        ASSERT_TRUE(reg.loadLibrary(elf64_path.string()));
        ASSERT_TRUE(reg.loadLibrary(coff_path.string()));

        EXPECT_EQ(reg.findLibraryForSymbol("elf32_exported_fn"), "libtest32.so");
        EXPECT_EQ(reg.findLibraryForSymbol("elf64_exported_fn"), "libtest64.so");
        EXPECT_EQ(reg.findLibraryForSymbol("VirtualProtect"), "kernel32.dll");

        const auto &libs = reg.getLoadedLibraries();
        ASSERT_EQ(libs.size(), 3u);
        EXPECT_EQ(libs[0].format, BinaryFormat::ELF32);
        EXPECT_EQ(libs[1].format, BinaryFormat::ELF64);
        EXPECT_EQ(libs[2].format, BinaryFormat::CoffImportLib);

        reg.clear();
        std::filesystem::remove_all(tmp_dir);
    }

    // ===========================================================================
    // 5. CallPatternAndBehaviorRuleTest
    // ===========================================================================


} // namespace traceql::test
