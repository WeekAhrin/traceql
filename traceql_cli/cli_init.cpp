#include "traceql_cli/cli_init.h"

#include "traceql_base/traceql_config.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>
#include <set>
#include <string>
#include <vector>

namespace traceql {

    namespace {

        std::string toLowerCopy(std::string_view text) {
            std::string out;
            out.reserve(text.size());
            for (const unsigned char c : text) {
                out.push_back(static_cast<char>(std::tolower(c)));
            }
            return out;
        }

        bool isShaderSourceOrBinaryExt(std::string_view ext_lower, std::string_view filename_lower) {
            if (filename_lower.ends_with(".def.sc")) {
                return false;
            }
            static constexpr std::array<std::string_view, 10> kShaderExts = {
                ".sc", ".spv", ".glsl", ".vert", ".frag", ".comp", ".hlsl", ".metal", ".msl", ".wgsl"};
            for (const std::string_view e : kShaderExts) {
                if (ext_lower == e) {
                    return true;
                }
            }
            return false;
        }

        bool containsWordAscii(std::string_view haystack, std::string_view needle) {
            size_t pos = 0;
            while ((pos = haystack.find(needle, pos)) != std::string_view::npos) {
                const bool left_ok =
                    (pos == 0) || (!std::isalnum(static_cast<unsigned char>(haystack[pos - 1])) &&
                                   haystack[pos - 1] != '_');
                const size_t end = pos + needle.size();
                const bool right_ok =
                    (end >= haystack.size()) ||
                    (!std::isalnum(static_cast<unsigned char>(haystack[end])) && haystack[end] != '_');
                if (left_ok && right_ok) {
                    return true;
                }
                pos += needle.size();
            }
            return false;
        }

        std::string joinCsv(const std::vector<std::string> &items) {
            if (items.empty()) {
                return "none";
            }
            std::string out;
            for (size_t i = 0; i < items.size(); ++i) {
                if (i > 0) {
                    out += ", ";
                }
                out += items[i];
            }
            return out;
        }

        bool writeConfigFile(const std::filesystem::path &path, std::string_view content) {
            std::error_code ec;
            if (path.has_parent_path()) {
                std::filesystem::create_directories(path.parent_path(), ec);
            }
            std::ofstream out(path, std::ios::binary | std::ios::trunc);
            if (!out.is_open()) {
                std::cerr << "[traceql] error: unable to open .traceql.json output: " << path.string() << "\n";
                return false;
            }
            out.write(content.data(), static_cast<std::streamsize>(content.size()));
            if (!out.good()) {
                std::cerr << "[traceql] error: failed writing .traceql.json output: " << path.string() << "\n";
                return false;
            }
            return true;
        }

    } // namespace

    int runInitConfig(std::string_view dir, bool force) {
        std::error_code ec;
        const std::filesystem::path root = dir.empty() ? std::filesystem::path(".") : std::filesystem::path(dir);
        if (!std::filesystem::is_directory(root, ec)) {
            std::cerr << "[traceql] error: --init directory not found: " << root.string() << "\n";
            return 1;
        }

        const std::filesystem::path out_path = root / ".traceql.json";
        if (std::filesystem::exists(out_path, ec) && !force) {
            std::cerr << "[traceql] error: " << out_path.string()
                      << " already exists (pass --force to overwrite)\n";
            return 1;
        }

        std::vector<std::string> ignore_paths;
        for (const std::string_view candidate : {"third_party", "build", "_deps", "CMake"}) {
            if (std::filesystem::is_directory(root / candidate, ec)) {
                ignore_paths.push_back(std::string(candidate) + "/");
            }
        }

        std::set<std::string> shader_dirs_set;
        std::set<std::string> gpu_backends_set;
        bool hint_win = false;
        bool hint_arm = false;
        bool hint_linux = false;

        auto scanTextForHints = [&](const std::filesystem::path &file_path, bool is_build_file) {
            const uintmax_t fsize = std::filesystem::file_size(file_path, ec);
            if (ec || fsize == 0 || fsize > 262144) {
                return;
            }
            std::ifstream in(file_path, std::ios::binary);
            if (!in.is_open()) {
                return;
            }
            std::string buf(static_cast<size_t>(std::min<uintmax_t>(fsize, 65536)), '\0');
            in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
            buf.resize(static_cast<size_t>(in.gcount()));
            const std::string lower = toLowerCopy(buf);

            if (containsWordAscii(lower, "vulkan") || lower.find("vkcreateinstance") != std::string::npos ||
                lower.find("vkcmd") != std::string::npos) {
                gpu_backends_set.insert("vulkan");
            }
            if (containsWordAscii(lower, "d3d12") || lower.find("id3d12") != std::string::npos) {
                gpu_backends_set.insert("d3d12");
            }
            if (containsWordAscii(lower, "d3d11") || lower.find("id3d11") != std::string::npos) {
                gpu_backends_set.insert("d3d11");
            }
            if (is_build_file
                    ? (containsWordAscii(lower, "metal") || lower.find("metal.framework") != std::string::npos)
                    : (lower.find("metal/metal.h") != std::string::npos ||
                       lower.find("mtlcommand") != std::string::npos)) {
                gpu_backends_set.insert("metal");
            }
            if (containsWordAscii(lower, "opengl") || containsWordAscii(lower, "gles") ||
                containsWordAscii(lower, "glad") || containsWordAscii(lower, "glew") ||
                lower.find("glcreateshader") != std::string::npos) {
                gpu_backends_set.insert("opengl");
            }
            if (containsWordAscii(lower, "bgfx")) {
                gpu_backends_set.insert("bgfx");
            }
            if (containsWordAscii(lower, "webgpu") || containsWordAscii(lower, "wgpu")) {
                gpu_backends_set.insert("webgpu");
            }

            if (containsWordAscii(lower, "win32") || containsWordAscii(lower, "win64") ||
                containsWordAscii(lower, "msvc") || containsWordAscii(lower, "mingw")) {
                hint_win = true;
            }
            if (containsWordAscii(lower, "android") || containsWordAscii(lower, "aarch64") ||
                containsWordAscii(lower, "arm64") || containsWordAscii(lower, "apple") ||
                containsWordAscii(lower, "darwin")) {
                hint_arm = true;
            }
            if (containsWordAscii(lower, "linux") || containsWordAscii(lower, "unix")) {
                hint_linux = true;
            }
        };

        size_t visited_entries = 0;
        size_t scanned_files = 0;
        static constexpr size_t kMaxEntries = 8000;
        static constexpr size_t kMaxScannedFiles = 120;
        static constexpr int kMaxDepth = 6;

        std::filesystem::recursive_directory_iterator it(
            root, std::filesystem::directory_options::skip_permission_denied, ec);
        const std::filesystem::recursive_directory_iterator end_it;
        while (!ec && it != end_it && visited_entries < kMaxEntries) {
            ++visited_entries;
            const auto &entry = *it;
            const std::filesystem::path &p = entry.path();
            const std::string name = p.filename().string();
            const std::string name_lower = toLowerCopy(name);

            if (entry.is_directory(ec)) {
                const bool skip = (name == ".git" || name == "build" || name == "_deps" || name == "node_modules" ||
                                   name == "third_party" || name == ".traceql" ||
                                   name_lower.starts_with("cmake-build-"));
                const std::filesystem::path rel = std::filesystem::relative(p, root, ec);
                std::string rel_str = rel.generic_string();
                if (skip || rel_str == "CMake/build" || rel_str.starts_with("CMake/build/") ||
                    it.depth() >= kMaxDepth) {
                    it.disable_recursion_pending();
                }
                it.increment(ec);
                continue;
            }

            if (entry.is_regular_file(ec)) {
                const std::string ext_lower = toLowerCopy(p.extension().string());
                if (isShaderSourceOrBinaryExt(ext_lower, name_lower)) {
                    const std::filesystem::path rel_parent = std::filesystem::relative(p.parent_path(), root, ec);
                    const std::string rel_dir = ec ? std::string(".") : rel_parent.generic_string();
                    shader_dirs_set.insert(rel_dir.empty() ? std::string(".") : rel_dir);
                } else if (scanned_files < kMaxScannedFiles) {
                    const bool is_build_file = (name == "CMakeLists.txt" || name == "meson.build" ||
                                                ext_lower == ".cmake" ||
                                                (ext_lower == ".json" && name != ".traceql.json" &&
                                                 name != "compile_commands.json"));
                    const bool is_header = (ext_lower == ".h" || ext_lower == ".hpp");
                    if (is_build_file || is_header) {
                        scanTextForHints(p, is_build_file);
                        ++scanned_files;
                    }
                }
            }
            it.increment(ec);
        }

        const bool cross_platform = (static_cast<int>(hint_win) + static_cast<int>(hint_arm) +
                                     static_cast<int>(hint_linux)) >= 2;
        std::vector<std::string> cpu_targets =
            cross_platform ? std::vector<std::string>{"sysv-amd64", "win64", "aapcs64"}
                           : std::vector<std::string>{"auto"};
        std::vector<std::string> gpu_targets(gpu_backends_set.begin(), gpu_backends_set.end());
        std::vector<std::string> shader_dirs(shader_dirs_set.begin(), shader_dirs_set.end());

        nlohmann::json pairs_json = nlohmann::json::array();
        if (!gpu_targets.empty()) {
            auto hasGpu = [&](std::string_view g) { return gpu_backends_set.contains(std::string(g)); };
            const std::string linux_gpu = hasGpu("vulkan")   ? "vulkan"
                                          : hasGpu("opengl") ? "opengl"
                                          : hasGpu("bgfx")   ? "bgfx"
                                                             : gpu_targets.front();
            if (cross_platform) {
                pairs_json.push_back({{"name", "desktop-linux"},
                                      {"cpu", "sysv-amd64"},
                                      {"gpu", linux_gpu},
                                      {"memory", "discrete"}});
                const std::string win_gpu = hasGpu("d3d12")    ? "d3d12"
                                            : hasGpu("d3d11")  ? "d3d11"
                                            : hasGpu("vulkan") ? "vulkan"
                                            : hasGpu("bgfx")   ? "bgfx"
                                                               : gpu_targets.front();
                pairs_json.push_back({{"name", "desktop-win64"},
                                      {"cpu", "win64"},
                                      {"gpu", win_gpu},
                                      {"memory", "discrete"}});
                if (hasGpu("metal")) {
                    pairs_json.push_back({{"name", "apple-silicon"},
                                          {"cpu", "aapcs64"},
                                          {"gpu", "apple-tbdr"},
                                          {"memory", "uma"}});
                }
                if (hasGpu("vulkan") || hasGpu("bgfx") || hasGpu("opengl")) {
                    pairs_json.push_back({{"name", "snapdragon-adreno"},
                                          {"cpu", "aapcs64"},
                                          {"gpu", "adreno"},
                                          {"memory", "uma"}});
                    pairs_json.push_back({{"name", "dimensity-mali"},
                                          {"cpu", "aapcs64"},
                                          {"gpu", "mali"},
                                          {"memory", "uma"}});
                }
            } else {
                pairs_json.push_back({{"name", "default"},
                                      {"cpu", "auto"},
                                      {"gpu", linux_gpu},
                                      {"memory", "discrete"}});
            }
        }

        const ThresholdsConfig default_thresholds;
        const ScoringConfig default_scoring;
        nlohmann::json doc = {
            {"version", 1},
            {"targets",
             {
                 {"cpu", cpu_targets},
                 {"gpu", gpu_targets},
                 {"pairs", std::move(pairs_json)},
             }},
            {"ignore", ignore_paths},
            {"thresholds",
             {
                 {"maxByvalBytes", default_thresholds.max_byval_bytes},
                 {"maxStackAllocaBytes", default_thresholds.max_stack_alloca_bytes},
                 {"maxHotStackAllocaBytes", default_thresholds.max_hot_stack_alloca_bytes},
                 {"maxSretBytes", default_thresholds.max_sret_bytes},
                 {"minPrefetchTripCount", default_thresholds.min_prefetch_trip_count},
                 {"maxSwitchCases", default_thresholds.max_switch_cases},
                 {"maxMemcpyInLoopBytes", default_thresholds.max_memcpy_in_loop_bytes},
                 {"cacheLineBytes", default_thresholds.cache_line_bytes},
                 {"checkColdAbi", default_thresholds.check_cold_abi},
             }},
            {"scoring",
             {
                 {"decayFactor", default_scoring.decay_factor},
                 {"weightCritical", default_scoring.weight_critical},
                 {"weightHigh", default_scoring.weight_high},
                 {"weightMedium", default_scoring.weight_medium},
                 {"weightLow", default_scoring.weight_low},
                 {"weightInfo", default_scoring.weight_info},
             }},
            {"warningsAsErrors", false},
            {"failOn", "error"},
        };
        if (!shader_dirs.empty()) {
            doc["shader"] = {{"dirs", shader_dirs}};
        }

        if (!writeConfigFile(out_path, doc.dump(2) + "\n")) {
            return 1;
        }

        std::cout << "  init         " << out_path.string() << "\n"
                  << "  cpu          " << joinCsv(cpu_targets) << "\n"
                  << "  gpu          " << joinCsv(gpu_targets) << "\n"
                  << "  shaders      " << joinCsv(shader_dirs) << "\n"
                  << "  ignore       " << joinCsv(ignore_paths) << "\n";
        return 0;
    }

} // namespace traceql
