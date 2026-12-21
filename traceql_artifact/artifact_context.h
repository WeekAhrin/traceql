#pragma once

#include "traceql_codegen/codegen_deps.h"

#include <cstdint>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

namespace traceql {

    struct ArtifactSectionInfo {
        std::string name;
        uint64_t size_bytes{0};
    };

    struct ArtifactSecurityInfo {
        bool probed{false};
        bool pie{false};
        bool nx{false};
        bool full_relro{false};
        bool partial_relro{false};
        bool stack_canary{false};
        bool stripped{false};
        bool has_rpath{false};
        std::string rpath_value;
    };

    struct ArtifactContext {
        std::string artifact_path;
        std::string format{"unknown"};
        std::string arch{"unknown"};
        uint64_t size_bytes{0};
        std::string sha256;
        std::vector<ArtifactSectionInfo> sections;
        BinaryDependencyInfo deps;
        ArtifactSecurityInfo security;

        [[nodiscard]] uint64_t sectionSize(std::string_view name) const noexcept;
        [[nodiscard]] nlohmann::json toJson() const;
    };

    /// @brief Inspects a linked artifact once (ELF/Mach-O/PE) and builds `ArtifactContext`.
    [[nodiscard]] ArtifactContext buildArtifactContext(const std::string &artifact_path,
                                                       const std::string &project_build_dir = {});

    /// @brief Computes SHA-256 hex digest of a file on disk.
    [[nodiscard]] std::string computeFileSha256(const std::string &path);

} // namespace traceql
