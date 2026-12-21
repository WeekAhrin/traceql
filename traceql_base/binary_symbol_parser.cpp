#include "traceql_base/binary_symbol_parser.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <utility>
#include <vector>

namespace traceql {

    namespace fs = std::filesystem;

    namespace {

        [[nodiscard]] bool hasSuffixCaseInsensitive(std::string_view str, std::string_view suffix) noexcept {
            if (str.size() < suffix.size())
                return false;
            const std::string_view tail = str.substr(str.size() - suffix.size());
            return std::equal(tail.begin(), tail.end(), suffix.begin(), [](char a, char b) {
                return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
            });
        }

        [[nodiscard]] bool isSupportedBinaryFilename(const fs::path &p) {
            const std::string filename = p.filename().string();
            return hasSuffixCaseInsensitive(filename, ".so") || filename.find(".so.") != std::string::npos ||
                   hasSuffixCaseInsensitive(filename, ".dll") || hasSuffixCaseInsensitive(filename, ".exe") ||
                   hasSuffixCaseInsensitive(filename, ".lib") || hasSuffixCaseInsensitive(filename, ".dll.a");
        }

        [[nodiscard]] BinaryFormat detectElfFormat(const std::string &file_path) {
            std::ifstream file(file_path, std::ios::binary);
            if (!file.is_open())
                return BinaryFormat::Unknown;
            uint8_t ident[6]{};
            if (!file.read(reinterpret_cast<char *>(ident), sizeof(ident))) {
                return BinaryFormat::Unknown;
            }
            if (ident[0] == 0x7F && ident[1] == 'E' && ident[2] == 'L' && ident[3] == 'F') {
                if (ident[4] == 1)
                    return BinaryFormat::ELF32;
                if (ident[4] == 2)
                    return BinaryFormat::ELF64;
            }
            return BinaryFormat::Unknown;
        }

        [[nodiscard]] BinaryFormat detectPeFormat(const std::string &file_path) {
            std::ifstream file(file_path, std::ios::binary);
            if (!file.is_open())
                return BinaryFormat::Unknown;

            uint16_t mz = 0;
            if (!file.read(reinterpret_cast<char *>(&mz), sizeof(mz)) || mz != 0x5A4D) {
                return BinaryFormat::Unknown;
            }
            int32_t lfanew = 0;
            file.seekg(60, std::ios::beg);
            if (!file.read(reinterpret_cast<char *>(&lfanew), sizeof(lfanew)) || lfanew <= 0) {
                return BinaryFormat::Unknown;
            }
            uint32_t pe_sig = 0;
            file.seekg(lfanew, std::ios::beg);
            if (!file.read(reinterpret_cast<char *>(&pe_sig), sizeof(pe_sig)) || pe_sig != 0x00004550) {
                return BinaryFormat::Unknown;
            }
            uint16_t opt_magic = 0;
            file.seekg(lfanew + 4 + 20, std::ios::beg);
            if (!file.read(reinterpret_cast<char *>(&opt_magic), sizeof(opt_magic))) {
                return BinaryFormat::Unknown;
            }
            if (opt_magic == 0x20B)
                return BinaryFormat::PE32Plus;
            if (opt_magic == 0x10B)
                return BinaryFormat::PE32;
            return BinaryFormat::Unknown;
        }

    } // namespace

    DynamicSymbolRegistry &DynamicSymbolRegistry::instance() noexcept {
        static DynamicSymbolRegistry s_instance;
        return s_instance;
    }

    void DynamicSymbolRegistry::clear() noexcept {
        symbol_to_library_.clear();
        visited_canonical_paths_.clear();
        loaded_libraries_.clear();
    }

    void DynamicSymbolRegistry::registerSymbol(std::string_view symbol_name, std::string_view library_name) {
        if (!symbol_name.empty() && !library_name.empty()) {
            symbol_to_library_[std::string(symbol_name)] = std::string(library_name);
        }
    }

    std::string_view DynamicSymbolRegistry::findLibraryForSymbol(std::string_view symbol_name) const noexcept {
        auto it = symbol_to_library_.find(std::string(symbol_name));
        if (it != symbol_to_library_.end()) {
            return it->second;
        }
        return {};
    }

    bool DynamicSymbolRegistry::loadLibrary(const std::string &file_path) {
        std::error_code ec;
        const fs::path canon_path = fs::weakly_canonical(file_path, ec);
        const std::string canon_str = ec ? file_path : canon_path.string();
        if (!visited_canonical_paths_.insert(canon_str).second) {
            return false;
        }

        std::vector<std::string> symbols;
        std::string lib_name;
        BinaryFormat format = BinaryFormat::Unknown;

        if (parseElfExports(file_path, symbols, lib_name)) {
            format = detectElfFormat(file_path);
            if (format == BinaryFormat::Unknown)
                format = BinaryFormat::ELF64;
        } else if (parsePeExports(file_path, symbols, lib_name)) {
            format = detectPeFormat(file_path);
            if (format == BinaryFormat::Unknown)
                format = BinaryFormat::PE32Plus;
        } else {
            std::vector<std::pair<std::string, std::string>> import_pairs;
            if (parseCoffImportLib(file_path, import_pairs)) {
                const std::string fallback_name = fs::path(file_path).filename().string();
                for (const auto &[sym, dll] : import_pairs) {
                    const std::string &target_lib = dll.empty() ? fallback_name : dll;
                    symbol_to_library_.try_emplace(sym, target_lib);
                    if (lib_name.empty() && !dll.empty()) {
                        lib_name = dll;
                    }
                }
                if (lib_name.empty()) {
                    lib_name = fallback_name;
                }
                ParsedLibraryInfo info{};
                info.file_path = file_path;
                info.library_name = lib_name;
                info.format = BinaryFormat::CoffImportLib;
                info.exported_symbol_count = import_pairs.size();
                loaded_libraries_.push_back(std::move(info));
                return true;
            }
            return false;
        }

        if (lib_name.empty()) {
            lib_name = fs::path(file_path).filename().string();
        }

        for (const auto &sym : symbols) {
            symbol_to_library_.try_emplace(sym, lib_name);
        }

        ParsedLibraryInfo info{};
        info.file_path = file_path;
        info.library_name = lib_name;
        info.format = format;
        info.exported_symbol_count = symbols.size();
        loaded_libraries_.push_back(std::move(info));

        return true;
    }

    size_t DynamicSymbolRegistry::scanDirectory(const std::string &dir_path, bool recursive) {
        size_t loaded_count = 0;
        std::error_code ec;

        if (!fs::exists(dir_path, ec) || !fs::is_directory(dir_path, ec)) {
            return 0;
        }

        auto process_entry = [&](const fs::path &p) {
            if (fs::is_regular_file(p, ec) && isSupportedBinaryFilename(p)) {
                if (loadLibrary(p.string())) {
                    ++loaded_count;
                }
            }
        };

        if (recursive) {
            for (const auto &entry :
                 fs::recursive_directory_iterator(dir_path, fs::directory_options::skip_permission_denied, ec)) {
                process_entry(entry.path());
            }
        } else {
            for (const auto &entry :
                 fs::directory_iterator(dir_path, fs::directory_options::skip_permission_denied, ec)) {
                process_entry(entry.path());
            }
        }

        return loaded_count;
    }

    size_t DynamicSymbolRegistry::scanDefaultSystemDirs() {
        size_t total = 0;
        std::error_code ec;

        auto scanIfExists = [&](const fs::path &dir, bool recursive) {
            if (fs::exists(dir, ec) && fs::is_directory(dir, ec)) {
                total += scanDirectory(dir.string(), recursive);
            }
        };

        auto scanEnvList = [&](const char *env_name, char sep) {
            if (const char *val = std::getenv(env_name)) {
                std::istringstream ss(val);
                std::string item;
                while (std::getline(ss, item, sep)) {
                    if (!item.empty()) {
                        total += scanDirectory(item, false);
                    }
                }
            }
        };

        // Android NDK / Sysroot discovery
        for (const char *ndk_env : {"ANDROID_NDK_HOME", "ANDROID_NDK_ROOT"}) {
            if (const char *ndk = std::getenv(ndk_env)) {
                const fs::path ndk_root(ndk);
                scanIfExists(ndk_root / "sysroot" / "usr" / "lib", true);
                const fs::path prebuilt = ndk_root / "toolchains" / "llvm" / "prebuilt";
                if (fs::exists(prebuilt, ec) && fs::is_directory(prebuilt, ec)) {
                    for (const auto &host_entry : fs::directory_iterator(prebuilt, ec)) {
                        scanIfExists(host_entry.path() / "sysroot" / "usr" / "lib", true);
                    }
                }
            }
        }

        if (const char *android_sysroot = std::getenv("ANDROID_SYSROOT")) {
            const fs::path sr(android_sysroot);
            scanIfExists(sr / "usr" / "lib", true);
            scanIfExists(sr / "usr" / "lib64", true);
            scanIfExists(sr, false);
        }

        // Generic cross-compilation SYSROOT
        if (const char *sysroot = std::getenv("SYSROOT")) {
            const fs::path sr(sysroot);
            scanIfExists(sr / "usr" / "lib64", false);
            scanIfExists(sr / "usr" / "lib", false);
            scanIfExists(sr / "lib64", false);
            scanIfExists(sr / "lib", false);
        }

        // Windows SDK (.lib import libraries)
        for (const char *winsdk_env : {"WINSDK", "WindowsSdkDir"}) {
            if (const char *sdk = std::getenv(winsdk_env)) {
                const fs::path sdk_root(sdk);
                scanIfExists(sdk_root / "Lib", true);
                scanIfExists(sdk_root, false);
            }
        }

#if defined(_WIN32)
        if (const char *sys_root = std::getenv("SystemRoot")) {
            total += scanDirectory(std::string(sys_root) + "\\System32", false);
            total += scanDirectory(std::string(sys_root) + "\\SysWOW64", false);
        } else {
            total += scanDirectory("C:\\Windows\\System32", false);
            total += scanDirectory("C:\\Windows\\SysWOW64", false);
        }
        scanEnvList("PATH", ';');
        scanEnvList("LIBRARY_PATH", ';');
#else
        scanEnvList("LD_LIBRARY_PATH", ':');
        scanEnvList("LIBRARY_PATH", ':');
        scanEnvList("PATH", ':');
        total += scanDirectory("/lib64", false);
        total += scanDirectory("/usr/lib64", false);
        total += scanDirectory("/lib", false);
        total += scanDirectory("/usr/lib", false);
        total += scanDirectory("/usr/local/lib64", false);
        total += scanDirectory("/usr/local/lib", false);
#endif
        return total;
    }


} // namespace traceql
