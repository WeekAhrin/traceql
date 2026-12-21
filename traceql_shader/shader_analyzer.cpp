#include "traceql_shader/shader_analyzer.h"

#include "traceql_shader/shader_source_analyzer.h"
#include "traceql_shader/spirv_analyzer.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <nlohmann/json.hpp>
#include <regex>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#if !defined(_WIN32)
#include <unistd.h>
#endif

namespace traceql {
    namespace {

        using shader_detail::emitGatedFinding;
        using shader_detail::kSpirvMagicBE;
        using shader_detail::kSpirvMagicLE;
        using shader_detail::readU32LE;
        using shader_detail::toLower;

        [[nodiscard]] uint16_t readU16LE(const uint8_t *p) noexcept {
            return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8));
        }

        [[nodiscard]] bool hasSpirvMagic(const std::vector<uint8_t> &bytes) noexcept {
            if (bytes.size() < 20) {
                return false;
            }
            const uint32_t magic = readU32LE(bytes.data());
            return magic == kSpirvMagicLE || magic == kSpirvMagicBE;
        }

        [[nodiscard]] bool hasBgfxBinaryMagic(const std::vector<uint8_t> &bytes) noexcept {
            if (bytes.size() < 12) {
                return false;
            }
            return (bytes[0] == 'V' || bytes[0] == 'F' || bytes[0] == 'C') && bytes[1] == 'S' && bytes[2] == 'H';
        }

        [[nodiscard]] bool readFileBytes(const std::filesystem::path &path, std::vector<uint8_t> &out) {
            std::ifstream in(path, std::ios::binary | std::ios::ate);
            if (!in) {
                return false;
            }
            const std::streamsize size = in.tellg();
            if (size < 0) {
                return false;
            }
            out.resize(static_cast<size_t>(size));
            in.seekg(0, std::ios::beg);
            if (size > 0 && !in.read(reinterpret_cast<char *>(out.data()), size)) {
                out.clear();
                return false;
            }
            return true;
        }

        [[nodiscard]] ShaderAnalysisResult analyzeBgfxBinaryBuffer(const std::vector<uint8_t> &bytes,
                                                                   std::string_view name, const RuleRegistry &rules) {
            ShaderAnalysisResult result;
            result.stats.format = ShaderFormat::BgfxBinary;
            result.stats.stage = "unknown";
            result.stats.files_analyzed = 1;

            if (bytes.size() < 12) {
                result.tool_notes = "bgfx binary too small.";
                return result;
            }

            if (bytes[0] == 'V') {
                result.stats.stage = "vertex";
            } else if (bytes[0] == 'F') {
                result.stats.stage = "fragment";
            } else if (bytes[0] == 'C') {
                result.stats.stage = "compute";
            }
            const uint8_t version = bytes[3];
            uint16_t uniform_count = 0;
            size_t pos = 12; // 4-byte magic+version + 4-byte hashIn + 4-byte hashOut
            if (pos + 2 <= bytes.size()) {
                uniform_count = readU16LE(bytes.data() + pos);
                pos += 2;
                // Skip uniform entries safely (bounded).
                for (uint16_t u = 0; u < uniform_count && pos < bytes.size(); ++u) {
                    const uint8_t name_len = bytes[pos++];
                    if (pos + name_len + 6 > bytes.size()) {
                        break;
                    }
                    pos += name_len;
                    pos += 6; // type(1) + num(1) + regIndex(2) + regCount(2)
                }
            }
            result.stats.uniforms = uniform_count;

            std::ostringstream notes;
            notes << "bgfx binary " << static_cast<char>(bytes[0]) << "SH v" << static_cast<unsigned>(version)
                  << ", uniforms=" << uniform_count;

            // Search for embedded SPIR-V magic inside the container payload.
            for (size_t i = 0; i + 20 <= bytes.size(); ++i) {
                const uint32_t m = readU32LE(bytes.data() + i);
                if (m == kSpirvMagicLE || m == kSpirvMagicBE) {
                    std::vector<uint8_t> spv(bytes.begin() + static_cast<ptrdiff_t>(i), bytes.end());
                    ShaderAnalysisResult spv_res = shader_detail::analyzeSpirvBuffer(spv, name, rules);
                    spv_res.stats.format = ShaderFormat::BgfxBinary;
                    if (spv_res.stats.stage == "unknown") {
                        spv_res.stats.stage = result.stats.stage;
                    }
                    spv_res.stats.uniforms = std::max(spv_res.stats.uniforms, result.stats.uniforms);
                    spv_res.tool_notes = notes.str() + " -> embedded " + spv_res.tool_notes;
                    return spv_res;
                }
            }

            // Detect DXBC / DXIL / MSL sections.
            const std::string_view raw_sv(reinterpret_cast<const char *>(bytes.data()), bytes.size());
            if (raw_sv.find("DXBC") != std::string_view::npos) {
                notes << ", payload=DXBC";
            } else if (raw_sv.find("DXIL") != std::string_view::npos) {
                notes << ", payload=DXIL";
            } else {
                const size_t msl_pos = raw_sv.find("#include <metal_stdlib>");
                if (msl_pos != std::string_view::npos) {
                    ShaderAnalysisResult msl_res =
                        shader_detail::analyzeSourceBuffer(raw_sv.substr(msl_pos), ShaderFormat::Metal, name, rules);
                    msl_res.stats.format = ShaderFormat::BgfxBinary;
                    if (msl_res.stats.stage == "unknown") {
                        msl_res.stats.stage = result.stats.stage;
                    }
                    msl_res.tool_notes = notes.str() + " -> embedded MSL text";
                    return msl_res;
                }
            }

            result.tool_notes = notes.str();
            return result;
        }

        [[nodiscard]] bool isSafeShellArg(std::string_view s) noexcept {
            if (s.empty()) {
                return false;
            }
            for (char c : s) {
                if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '/' || c == '\\' || c == '.' || c == '_' ||
                      c == '-' || c == ':' || c == '+')) {
                    return false;
                }
            }
            return true;
        }

    } // namespace

    ShaderFormat ShaderAnalyzer::detectFormat(const std::filesystem::path &path, const std::vector<uint8_t> &bytes) {
        if (hasSpirvMagic(bytes)) {
            return ShaderFormat::Spirv;
        }
        if (hasBgfxBinaryMagic(bytes)) {
            return ShaderFormat::BgfxBinary;
        }

        const std::string ext = toLower(path.extension().string());
        if (ext == ".spv" || ext == ".spirv") {
            return ShaderFormat::Spirv;
        }
        if (ext == ".glsl" || ext == ".vert" || ext == ".frag" || ext == ".comp" || ext == ".geom" || ext == ".tesc" ||
            ext == ".tese") {
            return ShaderFormat::Glsl;
        }
        if (ext == ".hlsl" || ext == ".hlsli" || ext == ".fx" || ext == ".ps" || ext == ".vs") {
            return ShaderFormat::Hlsl;
        }
        if (ext == ".metal" || ext == ".msl") {
            return ShaderFormat::Metal;
        }
        if (ext == ".wgsl") {
            return ShaderFormat::Wgsl;
        }
        if (ext == ".sc") {
            return ShaderFormat::BgfxSource;
        }
        if (ext == ".bin") {
            return ShaderFormat::BgfxBinary;
        }
        return ShaderFormat::Auto;
    }

    ShaderAnalysisResult ShaderAnalyzer::analyzeBuffer(const std::vector<uint8_t> &bytes, ShaderFormat format,
                                                       std::string_view name, const RuleRegistry &rules) {
        if (format == ShaderFormat::Auto) {
            format = detectFormat(std::filesystem::path(name), bytes);
        }

        switch (format) {
        case ShaderFormat::Spirv:
            return shader_detail::analyzeSpirvBuffer(bytes, name, rules);
        case ShaderFormat::BgfxBinary:
            return analyzeBgfxBinaryBuffer(bytes, name, rules);
        case ShaderFormat::Glsl:
        case ShaderFormat::Hlsl:
        case ShaderFormat::Metal:
        case ShaderFormat::Wgsl:
        case ShaderFormat::BgfxSource: {
            const std::string_view text(reinterpret_cast<const char *>(bytes.data()), bytes.size());
            return shader_detail::analyzeSourceBuffer(text, format, name, rules);
        }
        case ShaderFormat::Auto: {
            ShaderAnalysisResult empty;
            empty.tool_notes = "Unrecognized shader format.";
            return empty;
        }
        }
        return {};
    }

    ShaderAnalysisResult ShaderAnalyzer::analyzeFile(const std::filesystem::path &path, const RuleRegistry &rules) {
        std::vector<uint8_t> bytes;
        if (!readFileBytes(path, bytes)) {
            ShaderAnalysisResult err;
            err.tool_notes = "Failed to read shader file: " + path.string();
            return err;
        }
        const ShaderFormat fmt = detectFormat(path, bytes);
        return analyzeBuffer(bytes, fmt, path.string(), rules);
    }

    ShaderAnalysisResult ShaderAnalyzer::analyzeDirectory(const std::filesystem::path &dir, const RuleRegistry &rules) {
        ShaderAnalysisResult combined;
        std::error_code ec;
        if (!std::filesystem::exists(dir, ec) || !std::filesystem::is_directory(dir, ec)) {
            combined.tool_notes = "Directory does not exist: " + dir.string();
            return combined;
        }

        uint32_t files_analyzed = 0;
        std::vector<std::filesystem::path> files;
        for (const auto &entry : std::filesystem::recursive_directory_iterator(dir, ec)) {
            if (ec) {
                break;
            }
            if (!entry.is_regular_file(ec)) {
                continue;
            }
            const std::string lower_filename = toLower(entry.path().filename().string());
            if (lower_filename.ends_with(".def.sc")) {
                continue;
            }
            if (detectFormat(entry.path()) != ShaderFormat::Auto) {
                files.push_back(entry.path());
            }
        }
        std::sort(files.begin(), files.end());

        for (const auto &file : files) {
            ShaderAnalysisResult res = analyzeFile(file, rules);
            ++files_analyzed;
            combined.stats.instruction_count += res.stats.instruction_count;
            combined.stats.texture_samples += res.stats.texture_samples;
            combined.stats.branches += res.stats.branches;
            combined.stats.fp16_ops += res.stats.fp16_ops;
            combined.stats.fp32_ops += res.stats.fp32_ops;
            combined.stats.local_array_bytes += res.stats.local_array_bytes;
            combined.stats.uniforms += res.stats.uniforms;
            combined.stats.uses_discard = combined.stats.uses_discard || res.stats.uses_discard;
            combined.stats.writes_frag_depth = combined.stats.writes_frag_depth || res.stats.writes_frag_depth;
            combined.stats.has_subgroup_ops = combined.stats.has_subgroup_ops || res.stats.has_subgroup_ops;
            for (auto &f : res.findings) {
                combined.findings.push_back(std::move(f));
            }
        }

        combined.stats.files_analyzed = files_analyzed;
        combined.tool_notes = "Analyzed " + std::to_string(files_analyzed) + " shader file(s) in " + dir.string();
        return combined;
    }

    bool ShaderAnalyzer::isExternalToolAvailable(std::string_view tool_name) noexcept {
        if (tool_name.empty()) {
            return false;
        }
        const char *path_env = std::getenv("PATH");
        if (!path_env || path_env[0] == '\0') {
            return false;
        }
        try {
            const std::string_view path_sv(path_env);
#if defined(_WIN32)
            constexpr char kSep = ';';
#else
            constexpr char kSep = ':';
#endif
            size_t start = 0;
            while (start <= path_sv.size()) {
                const size_t end = path_sv.find(kSep, start);
                const std::string_view dir_sv =
                    (end == std::string_view::npos) ? path_sv.substr(start) : path_sv.substr(start, end - start);
                if (!dir_sv.empty()) {
                    std::filesystem::path candidate = std::filesystem::path(dir_sv) / std::string(tool_name);
                    std::error_code ec;
                    if (std::filesystem::is_regular_file(candidate, ec)) {
#if !defined(_WIN32)
                        if (::access(candidate.c_str(), X_OK) == 0) {
                            return true;
                        }
#else
                        return true;
#endif
                    }
                }
                if (end == std::string_view::npos) {
                    break;
                }
                start = end + 1;
            }
        } catch (...) {
            return false;
        }
        return false;
    }

    std::vector<PerfFinding> ShaderAnalyzer::analyzeWithMalioc(const std::filesystem::path &path,
                                                               std::string_view core_name) {
        std::vector<PerfFinding> findings;
        if (!isExternalToolAvailable("malioc")) {
            return findings;
        }
        const std::string path_str = path.string();
        if (!isSafeShellArg(path_str) || (!core_name.empty() && !isSafeShellArg(core_name))) {
            return findings;
        }

        std::string cmd = "malioc --format=json";
        if (!core_name.empty()) {
            cmd += " -c " + std::string(core_name);
        }
        cmd += " " + path_str + " 2>/dev/null";

#if defined(_WIN32)
        FILE *pipe = _popen(cmd.c_str(), "r");
#else
        FILE *pipe = ::popen(cmd.c_str(), "r");
#endif
        if (!pipe) {
            return findings;
        }
        std::string output;
        std::array<char, 4096> buf{};
        while (std::fgets(buf.data(), static_cast<int>(buf.size()), pipe) != nullptr) {
            output.append(buf.data());
        }
#if defined(_WIN32)
        _pclose(pipe);
#else
        ::pclose(pipe);
#endif
        if (output.empty()) {
            return findings;
        }

        try {
            const nlohmann::json j = nlohmann::json::parse(output);
            if (!j.contains("shaders") || !j["shaders"].is_array()) {
                return findings;
            }
            for (const auto &shader : j["shaders"]) {
                if (!shader.contains("variants") || !shader["variants"].is_array()) {
                    continue;
                }
                for (const auto &var : shader["variants"]) {
                    std::ostringstream detail;
                    if (var.contains("name") && var["name"].is_string()) {
                        detail << "variant=" << var["name"].get<std::string>() << " ";
                    }
                    if (var.contains("performance") && var["performance"].contains("longest_path_cycles")) {
                        const auto &cycles = var["performance"]["longest_path_cycles"];
                        if (cycles.contains("cycle_count") && cycles["cycle_count"].is_array()) {
                            detail << "longest_path_cycles=" << cycles["cycle_count"].dump() << " ";
                        }
                    }
                    if (var.contains("properties") && var["properties"].is_array()) {
                        for (const auto &prop : var["properties"]) {
                            if (prop.contains("name") && prop.contains("value") &&
                                prop["name"].get<std::string>() == "work_registers_used") {
                                detail << "work_registers_used=" << prop["value"].dump();
                            }
                        }
                    }
                    PerfFinding f;
                    f.category = PerfCategory::L1L3Locality;
                    f.severity = PerfSeverity::Info;
                    f.rule_id = "mali/malioc-stats";
                    f.title = "Mali Offline Compiler shader statistics";
                    f.file = path_str;
                    f.detail = detail.str();
                    f.recommendation = "Review Mali cycle counts and work register usage for occupancy targets.";
                    findings.push_back(std::move(f));
                }
            }
        } catch (...) {
            return {};
        }
        return findings;
    }

    std::vector<PerfFinding> ShaderAnalyzer::analyzeWithRga(const std::filesystem::path &path, std::string_view asic,
                                                            const RuleRegistry &rules) {
        std::vector<PerfFinding> findings;
        if (!isExternalToolAvailable("rga")) {
            return findings;
        }
        const std::string path_str = path.string();
        if (!isSafeShellArg(path_str) || (!asic.empty() && !isSafeShellArg(asic))) {
            return findings;
        }
        const std::string target_asic = asic.empty() ? std::string("gfx1100") : std::string(asic);
        const std::string cmd = "rga -s vk-spv-offline -c " + target_asic + " --comp " + path_str +
                                " --isa - 2>&1";

#if defined(_WIN32)
        FILE *pipe = _popen(cmd.c_str(), "r");
#else
        FILE *pipe = ::popen(cmd.c_str(), "r");
#endif
        if (!pipe) {
            return findings;
        }
        std::string output;
        std::array<char, 4096> buf{};
        while (std::fgets(buf.data(), static_cast<int>(buf.size()), pipe) != nullptr) {
            output.append(buf.data());
        }
#if defined(_WIN32)
        const int exit_code = _pclose(pipe);
#else
        const int exit_code = ::pclose(pipe);
#endif
        if (exit_code != 0 || output.empty()) {
            return findings;
        }

        // Summarize VGPR/SGPR/ISA stats if present in rga output.
        std::string summary = "ASIC=" + target_asic;
        static const std::regex kVgprRe(R"(VGPRs?\s*[:=]\s*(\d+))", std::regex::icase);
        static const std::regex kSgprRe(R"(SGPRs?\s*[:=]\s*(\d+))", std::regex::icase);
        std::smatch m;
        if (std::regex_search(output, m, kVgprRe)) {
            summary += ", VGPRs=" + m[1].str();
        }
        if (std::regex_search(output, m, kSgprRe)) {
            summary += ", SGPRs=" + m[1].str();
        }
        emitGatedFinding(findings, rules, "amd/rga-stats", "amd", "info", PerfSeverity::Info,
                         PerfCategory::L1L3Locality, "AMD Radeon GPU Analyzer shader statistics", path_str, 0, 10,
                         std::move(summary), "Review RGA VGPR/SGPR counts and wave occupancy for the target ASIC.");
        return findings;
    }

    bool ShaderAnalyzer::validateWithSpirvVal(const std::filesystem::path &path, std::string *diagnostics) {
        if (!isExternalToolAvailable("spirv-val")) {
            if (diagnostics) {
                *diagnostics = "spirv-val not available on PATH";
            }
            return true;
        }
        const std::string path_str = path.string();
        if (!isSafeShellArg(path_str)) {
            if (diagnostics) {
                *diagnostics = "Unsafe shader path rejected for spirv-val";
            }
            return false;
        }
        const std::string cmd = "spirv-val " + path_str + " 2>&1";

#if defined(_WIN32)
        FILE *pipe = _popen(cmd.c_str(), "r");
#else
        FILE *pipe = ::popen(cmd.c_str(), "r");
#endif
        if (!pipe) {
            if (diagnostics) {
                *diagnostics = "Failed to spawn spirv-val";
            }
            return true;
        }
        std::string output;
        std::array<char, 4096> buf{};
        while (std::fgets(buf.data(), static_cast<int>(buf.size()), pipe) != nullptr) {
            output.append(buf.data());
        }
#if defined(_WIN32)
        const int exit_code = _pclose(pipe);
#else
        const int exit_code = ::pclose(pipe);
#endif
        if (diagnostics) {
            *diagnostics = std::move(output);
        }
        return exit_code == 0;
    }

} // namespace traceql
