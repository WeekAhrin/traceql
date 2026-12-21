#include "traceql_base/traceql_config.h"
#include "traceql_base/traceql_config_internal.h"

#include <algorithm>
#include <cctype>
#include <string>
#include <string_view>

namespace traceql {

    using namespace config_detail;

    TargetDomain TraceqlConfig::parseDomain(std::string_view s) noexcept {
        const std::string_view t = trimAscii(s);
        if (equalsIgnoreCaseAscii(t, "cpu")) {
            return TargetDomain::Cpu;
        }
        if (equalsIgnoreCaseAscii(t, "gpu")) {
            return TargetDomain::Gpu;
        }
        if (equalsIgnoreCaseAscii(t, "cpu-gpu") || equalsIgnoreCaseAscii(t, "cpu_gpu") ||
            equalsIgnoreCaseAscii(t, "cpugpu") || equalsIgnoreCaseAscii(t, "soc") ||
            equalsIgnoreCaseAscii(t, "pair") || equalsIgnoreCaseAscii(t, "uma")) {
            return TargetDomain::CpuGpu;
        }
        return TargetDomain::Any;
    }

    std::string_view TraceqlConfig::domainName(TargetDomain domain) noexcept {
        switch (domain) {
            case TargetDomain::Cpu:
                return "cpu";
            case TargetDomain::Gpu:
                return "gpu";
            case TargetDomain::CpuGpu:
                return "cpu-gpu";
            case TargetDomain::Any:
                return "any";
        }
        return "any";
    }

    bool TraceqlConfig::isKnownCpuTarget(std::string_view name) noexcept {
        const std::string_view t = trimAscii(name);
        return equalsIgnoreCaseAscii(t, "auto") || equalsIgnoreCaseAscii(t, "sysv-amd64") ||
               equalsIgnoreCaseAscii(t, "win64") || equalsIgnoreCaseAscii(t, "aapcs64") ||
               equalsIgnoreCaseAscii(t, "x86-microarch") || equalsIgnoreCaseAscii(t, "arm64-microarch") ||
               equalsIgnoreCaseAscii(t, "arm64-sve");
    }

    AbiProfile TraceqlConfig::getAbiProfile(std::string_view name) {
        const std::string lower = toLowerAscii(name);
        if (lower == "win64" || lower == "windows" || lower == "win" || lower == "msvc" || lower == "mingw") {
            return AbiProfile{"win64", 4, 4, true, 8, true, true};
        }
        if (lower == "aapcs64" || lower == "arm64" || lower == "aarch64") {
            return AbiProfile{"aapcs64", 8, 8, false, 16, true, true};
        }
        return AbiProfile{"sysv-amd64", 6, 8, false, 16, true, true};
    }

    GpuProfile TraceqlConfig::getGpuProfile(std::string_view name) {
        const std::string lower = toLowerAscii(trimAscii(name));
        if (lower == "adreno" || lower == "qualcomm-adreno") {
            return GpuProfile{"adreno", "qualcomm", true, 64, 256, true, "ubwc"};
        }
        if (lower == "mali" || lower == "arm-mali") {
            return GpuProfile{"mali", "arm", true, 16, 256, true, "afbc"};
        }
        if (lower == "immortalis") {
            return GpuProfile{"immortalis", "arm", true, 16, 256, true, "afbc"};
        }
        if (lower == "apple-tbdr" || lower == "apple") {
            return GpuProfile{"apple-tbdr", "apple", true, 32, 256, true, "none"};
        }
        if (lower == "amd-rdna" || lower == "rdna" || lower == "amd") {
            return GpuProfile{"amd-rdna", "amd", false, 32, 256, true, "dcc"};
        }
        if (lower == "intel-xe" || lower == "intel") {
            return GpuProfile{"intel-xe", "intel", false, 16, 256, true, "none"};
        }
        if (lower == "nvidia" || lower == "nv") {
            return GpuProfile{"nvidia", "nvidia", false, 32, 256, true, "none"};
        }
        if (lower == "vulkan" || lower == "vk") {
            return GpuProfile{"vulkan", "generic", false, 32, 256, false, "none"};
        }
        if (lower == "metal" || lower == "mtl") {
            return GpuProfile{"metal", "apple", true, 32, 256, true, "none"};
        }
        if (lower == "d3d12" || lower == "dx12") {
            return GpuProfile{"d3d12", "generic", false, 32, 256, false, "none"};
        }
        if (lower == "bgfx") {
            return GpuProfile{"bgfx", "generic", false, 32, 256, false, "none"};
        }
        if (lower == "opengl" || lower == "gl") {
            return GpuProfile{"opengl", "generic", false, 32, 256, false, "none"};
        }
        return GpuProfile{lower, "unknown", false, 32, 256, false, "none"};
    }

    PlatformPair TraceqlConfig::getPlatformPair(std::string_view name) {
        const std::string lower = toLowerAscii(trimAscii(name));
        if (lower == "snapdragon-adreno" || lower == "snapdragon") {
            return PlatformPair{"snapdragon-adreno", "aapcs64", "adreno", "uma"};
        }
        if (lower == "dimensity-mali" || lower == "dimensity") {
            return PlatformPair{"dimensity-mali", "aapcs64", "mali", "uma"};
        }
        if (lower == "apple-silicon" || lower == "apple") {
            return PlatformPair{"apple-silicon", "aapcs64", "apple-tbdr", "uma"};
        }
        if (lower == "desktop-win64" || lower == "win64") {
            return PlatformPair{"desktop-win64", "win64", "d3d12", "discrete"};
        }
        if (lower == "desktop-linux-amd64" || lower == "desktop-linux" || lower == "linux-amd64") {
            return PlatformPair{"desktop-linux-amd64", "sysv-amd64", "vulkan", "discrete"};
        }
        return PlatformPair{lower, "sysv-amd64", "vulkan", "discrete"};
    }

    bool TraceqlConfig::isTargetMatch(TargetDomain domain, std::string_view target,
                                      std::string_view triple) const noexcept {
        if (!enabled_domains.empty() && domain != TargetDomain::Any) {
            bool domain_ok = false;
            for (const std::string &d : enabled_domains) {
                if (d == "*" || equalsIgnoreCaseAscii(d, "any") || parseDomain(d) == domain) {
                    domain_ok = true;
                    break;
                }
            }
            if (!domain_ok) {
                return false;
            }
        }

        const std::string_view trimmed_target = trimAscii(target);
        if (trimmed_target.empty() || trimmed_target == "*" || domain == TargetDomain::Any) {
            return true;
        }

        auto token_matches = [&](std::string_view tok) noexcept -> bool {
            tok = trimAscii(tok);
            if (tok.empty() || tok == "*") {
                return true;
            }
            switch (domain) {
                case TargetDomain::Cpu: {
                    const std::string_view wanted = canonicalAbiName(tok);
                    if (target_abis.empty()) {
                        return equalsIgnoreCaseAscii(inferAbiNameFromTripleNoexcept(triple), wanted);
                    }
                    for (const std::string &abi : target_abis) {
                        const std::string_view resolved =
                            equalsIgnoreCaseAscii(abi, "auto") ? inferAbiNameFromTripleNoexcept(triple)
                                                               : canonicalAbiName(abi);
                        if (equalsIgnoreCaseAscii(resolved, wanted)) {
                            return true;
                        }
                    }
                    return false;
                }
                case TargetDomain::Gpu: {
                    if (target_gpus.empty()) {
                        return true;
                    }
                    for (const std::string &g : target_gpus) {
                        if (g == "*" || equalsIgnoreCaseAscii(g, tok)) {
                            return true;
                        }
                    }
                    return false;
                }
                case TargetDomain::CpuGpu: {
                    if (target_pairs.empty()) {
                        return true;
                    }
                    for (const PlatformPair &p : target_pairs) {
                        if (equalsIgnoreCaseAscii(p.name, tok) || equalsIgnoreCaseAscii(p.memory_model, tok) ||
                            equalsIgnoreCaseAscii(p.gpu, tok) || equalsIgnoreCaseAscii(p.cpu, tok)) {
                            return true;
                        }
                    }
                    return false;
                }
                case TargetDomain::Any:
                    return true;
            }
            return true;
        };

        size_t pos = 0;
        while (pos < trimmed_target.size()) {
            const size_t comma = trimmed_target.find(',', pos);
            const std::string_view tok = (comma == std::string_view::npos)
                                             ? trimmed_target.substr(pos)
                                             : trimmed_target.substr(pos, comma - pos);
            if (token_matches(tok)) {
                return true;
            }
            if (comma == std::string_view::npos) {
                break;
            }
            pos = comma + 1;
        }
        return false;
    }

    std::vector<AbiProfile> TraceqlConfig::resolveTargetAbis(std::string_view triple) const {
        std::vector<AbiProfile> resolved;
        auto push_unique = [&](AbiProfile profile) {
            for (const AbiProfile &existing : resolved) {
                if (existing.name == profile.name) {
                    return;
                }
            }
            resolved.push_back(std::move(profile));
        };

        if (target_abis.empty()) {
            push_unique(getAbiProfile(inferAbiNameFromTripleNoexcept(triple)));
            return resolved;
        }

        for (const std::string &abi_name : target_abis) {
            if (toLowerAscii(abi_name) == "auto") {
                push_unique(getAbiProfile(inferAbiNameFromTripleNoexcept(triple)));
            } else {
                push_unique(getAbiProfile(abi_name));
            }
        }

        if (resolved.empty()) {
            push_unique(getAbiProfile(inferAbiNameFromTripleNoexcept(triple)));
        }
        return resolved;
    }

    bool TraceqlConfig::isSystemPath(std::string_view path) noexcept {
        if (path.empty()) {
            return false;
        }
        return path.find("/usr/") != std::string_view::npos ||
               path.find("/lib/") != std::string_view::npos ||
               path.find("/include/c++/") != std::string_view::npos;
    }

    bool TraceqlConfig::isPathExcluded(std::string_view path) const noexcept {
        if (path.empty()) {
            return false;
        }
        const std::string norm = normalizeSlashes(path);
        if (isSystemPath(norm)) {
            return true;
        }
        for (const std::string &pattern : exclude_paths) {
            if (pattern.empty()) {
                continue;
            }
            const std::string norm_pat = normalizeSlashes(pattern);
            if (norm.find(norm_pat) != std::string::npos) {
                return true;
            }
        }
        return false;
    }

    bool TraceqlConfig::isGeneratedPath(std::string_view path, std::string_view project_build_dir) noexcept {
        if (path.empty()) {
            return false;
        }
        const std::string norm = normalizeSlashes(path);
        if (!project_build_dir.empty()) {
            std::string norm_build = normalizeSlashes(project_build_dir);
            while (norm_build.size() > 1 && norm_build.back() == '/') {
                norm_build.pop_back();
            }
            if (!norm_build.empty() && norm.size() > norm_build.size() &&
                norm.compare(0, norm_build.size(), norm_build) == 0 && norm[norm_build.size()] == '/') {
                return true;
            }
        }
        if (norm.find("/CMakeFiles/") != std::string::npos || norm.find("_autogen/") != std::string::npos ||
            norm.find("/.cmake/") != std::string::npos) {
            return true;
        }
        const size_t slash = norm.rfind('/');
        const std::string_view base =
            (slash == std::string::npos) ? std::string_view(norm) : std::string_view(norm).substr(slash + 1);
        auto startsWith = [](std::string_view s, std::string_view p) noexcept {
            return s.size() >= p.size() && s.substr(0, p.size()) == p;
        };
        auto endsWith = [](std::string_view s, std::string_view p) noexcept {
            return s.size() >= p.size() && s.substr(s.size() - p.size()) == p;
        };
        if (startsWith(base, "moc_") || startsWith(base, "qrc_") || startsWith(base, "ui_")) {
            return true;
        }
        if (endsWith(base, ".pb.cc") || endsWith(base, ".pb.h") || endsWith(base, ".grpc.pb.cc") ||
            endsWith(base, ".grpc.pb.h") || endsWith(base, ".capnp.c++") || endsWith(base, ".capnp.h") ||
            endsWith(base, "_generated.h") || endsWith(base, ".generated.h") || endsWith(base, ".generated.cpp")) {
            return true;
        }
        return false;
    }

    bool TraceqlConfig::isSymbolExcluded(std::string_view sym) const noexcept {
        if (sym.empty()) {
            return false;
        }
        for (const std::string &pattern : exclude_symbols) {
            if (!pattern.empty() && sym.find(pattern) != std::string_view::npos) {
                return true;
            }
        }
        return false;
    }

    bool TraceqlConfig::isHotFunction(std::string_view fn_name) const noexcept {
        if (fn_name.empty()) {
            return false;
        }
        for (const std::string &pattern : hot_functions) {
            if (!pattern.empty() && fn_name.find(pattern) != std::string_view::npos) {
                return true;
            }
        }
        return false;
    }

} // namespace traceql
