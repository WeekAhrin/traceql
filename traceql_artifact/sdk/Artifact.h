#pragma once

#include <cstddef>
#include <cstdint>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <vector>

namespace traceql::artifact {

    /// @brief Binary container format detected by magic bytes.
    enum class Format : uint8_t {
        Unknown = 0,
        Elf,
        MachO,
        Pe,
    };

    [[nodiscard]] inline Format parseFormat(std::string_view s) noexcept {
        if (s == "elf") {
            return Format::Elf;
        }
        if (s == "macho") {
            return Format::MachO;
        }
        if (s == "pe") {
            return Format::Pe;
        }
        return Format::Unknown;
    }

    [[nodiscard]] inline std::string_view formatName(Format f) noexcept {
        switch (f) {
        case Format::Elf:
            return "elf";
        case Format::MachO:
            return "macho";
        case Format::Pe:
            return "pe";
        case Format::Unknown:
            return "unknown";
        }
        return "unknown";
    }

    /// @brief Linked binary section descriptor (e.g. `.text`, `.rodata`, `.data`, `.bss`).
    struct Section {
        std::string name;
        uint64_t size_bytes{0};

        [[nodiscard]] bool isCode() const noexcept {
            return name == ".text" || name == "__text" || name == ".init" || name == ".plt";
        }
        [[nodiscard]] bool isReadOnlyData() const noexcept {
            return name == ".rodata" || name == "__cstring" || name == ".rdata";
        }
    };

    /// @brief Dynamic linker & library dependency facts.
    struct DepsInfo {
        std::vector<std::string> needed_libs;
        std::vector<std::string> unused_libs;
        std::vector<std::string> unresolved_imports;
        size_t project_lib_count{0};
        size_t external_lib_count{0};
        size_t imported_count{0};

        [[nodiscard]] bool hasLib(std::string_view substr) const noexcept {
            for (const std::string &lib : needed_libs) {
                if (lib.find(substr) != std::string::npos) {
                    return true;
                }
            }
            return false;
        }
        [[nodiscard]] bool isFreestanding() const noexcept {
            return external_lib_count == 0;
        }
        [[nodiscard]] bool hasUnusedLibs() const noexcept {
            return !unused_libs.empty();
        }
    };

    /// @brief Security mitigation flags detected on the linked binary.
    struct SecurityInfo {
        bool probed{false};
        bool pie{false};
        bool nx{false};
        bool full_relro{false};
        bool partial_relro{false};
        bool stack_canary{false};
        bool stripped{false};
        bool has_rpath{false};
        std::string rpath_value;

        [[nodiscard]] bool hasRelro() const noexcept {
            return full_relro || partial_relro;
        }
    };

    /// @brief Immutable view of a linked binary artifact exposed to post-link passes.
    class Artifact {
      public:
        Artifact() = default;

        void loadFromJson(const nlohmann::json &j, std::string fallback_path = {}) {
            path_ = j.value("artifact_path", std::move(fallback_path));
            format_str_ = j.value("format", std::string{"unknown"});
            format_ = parseFormat(format_str_);
            arch_ = j.value("arch", std::string{"unknown"});
            size_bytes_ = j.value("size_bytes", uint64_t{0});
            sha256_ = j.value("sha256", std::string{});

            sections_.clear();
            if (j.contains("sections") && j["sections"].is_array()) {
                for (const auto &s : j["sections"]) {
                    if (s.is_object()) {
                        sections_.push_back({s.value("name", std::string{}), s.value("size_bytes", uint64_t{0})});
                    }
                }
            }

            deps_ = {};
            if (j.contains("deps") && j["deps"].is_object()) {
                const auto &d = j["deps"];
                auto readStrVec = [&](const char *k, std::vector<std::string> &out) {
                    if (d.contains(k) && d[k].is_array()) {
                        for (const auto &el : d[k]) {
                            if (el.is_string()) {
                                out.push_back(el.get<std::string>());
                            }
                        }
                    }
                };
                readStrVec("needed_libs", deps_.needed_libs);
                readStrVec("unused_libs", deps_.unused_libs);
                readStrVec("unresolved_imports", deps_.unresolved_imports);
                deps_.project_lib_count = d.value("project_lib_count", size_t{0});
                deps_.external_lib_count = d.value("external_lib_count", size_t{0});
                deps_.imported_count = d.value("imported_count", size_t{0});
            }

            security_ = {};
            if (j.contains("security") && j["security"].is_object()) {
                const auto &sec = j["security"];
                security_.probed = sec.value("probed", false);
                security_.pie = sec.value("pie", false);
                security_.nx = sec.value("nx", false);
                security_.full_relro = sec.value("full_relro", false);
                security_.partial_relro = sec.value("partial_relro", false);
                security_.stack_canary = sec.value("stack_canary", false);
                security_.stripped = sec.value("stripped", false);
                security_.has_rpath = sec.value("has_rpath", false);
                security_.rpath_value = sec.value("rpath_value", std::string{});
            }
        }

        [[nodiscard]] const std::string &path() const noexcept {
            return path_;
        }
        [[nodiscard]] Format format() const noexcept {
            return format_;
        }
        [[nodiscard]] std::string_view formatString() const noexcept {
            return format_str_;
        }
        [[nodiscard]] bool isElf() const noexcept {
            return format_ == Format::Elf;
        }
        [[nodiscard]] bool isMachO() const noexcept {
            return format_ == Format::MachO;
        }
        [[nodiscard]] bool isPe() const noexcept {
            return format_ == Format::Pe;
        }
        [[nodiscard]] const std::string &arch() const noexcept {
            return arch_;
        }
        [[nodiscard]] uint64_t sizeBytes() const noexcept {
            return size_bytes_;
        }
        [[nodiscard]] const std::string &sha256() const noexcept {
            return sha256_;
        }
        [[nodiscard]] const std::vector<Section> &sections() const noexcept {
            return sections_;
        }
        [[nodiscard]] const DepsInfo &deps() const noexcept {
            return deps_;
        }
        [[nodiscard]] const SecurityInfo &security() const noexcept {
            return security_;
        }

        [[nodiscard]] bool hasSection(std::string_view name) const noexcept {
            return findSection(name) != nullptr;
        }
        [[nodiscard]] const Section *findSection(std::string_view name) const noexcept {
            for (const Section &s : sections_) {
                if (s.name == name) {
                    return &s;
                }
            }
            return nullptr;
        }
        [[nodiscard]] uint64_t sectionSize(std::string_view name) const noexcept {
            const Section *s = findSection(name);
            return s != nullptr ? s->size_bytes : 0;
        }
        [[nodiscard]] uint64_t totalCodeBytes() const noexcept {
            uint64_t total = 0;
            for (const Section &s : sections_) {
                if (s.isCode()) {
                    total += s.size_bytes;
                }
            }
            return total;
        }

      private:
        std::string path_;
        Format format_{Format::Unknown};
        std::string format_str_{"unknown"};
        std::string arch_{"unknown"};
        uint64_t size_bytes_{0};
        std::string sha256_;
        std::vector<Section> sections_;
        DepsInfo deps_;
        SecurityInfo security_;
    };

} // namespace traceql::artifact
