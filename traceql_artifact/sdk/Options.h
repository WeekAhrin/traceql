#pragma once

#include <cstdint>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

namespace traceql::artifact {

    /// @brief Typed read-only view of pass-specific JSON options from `.traceql.json`.
    class PassOptions {
      public:
        PassOptions() = default;

        void loadFromJsonString(const char *json_str) {
            if (json_str == nullptr || json_str[0] == '\0') {
                data_ = nlohmann::json::object();
                return;
            }
            nlohmann::json parsed = nlohmann::json::parse(json_str, nullptr, false);
            data_ = (!parsed.is_discarded() && parsed.is_object()) ? std::move(parsed) : nlohmann::json::object();
        }

        [[nodiscard]] bool has(const std::string &key) const {
            return data_.is_object() && data_.contains(key);
        }

        template <typename T>
        [[nodiscard]] T get(const std::string &key, T default_value) const {
            if (!has(key)) {
                return default_value;
            }
            try {
                return data_.at(key).get<T>();
            } catch (...) {
                return default_value;
            }
        }

        [[nodiscard]] std::string getString(const std::string &key, std::string default_value = {}) const {
            return get<std::string>(key, std::move(default_value));
        }

        [[nodiscard]] uint64_t getUInt(const std::string &key, uint64_t default_value = 0) const {
            return get<uint64_t>(key, default_value);
        }

        [[nodiscard]] bool getBool(const std::string &key, bool default_value = false) const {
            return get<bool>(key, default_value);
        }

        [[nodiscard]] std::vector<std::string> getStringList(const std::string &key) const {
            std::vector<std::string> out;
            if (has(key) && data_.at(key).is_array()) {
                for (const auto &el : data_.at(key)) {
                    if (el.is_string()) {
                        out.push_back(el.get<std::string>());
                    }
                }
            }
            return out;
        }

        [[nodiscard]] const nlohmann::json &raw() const noexcept {
            return data_;
        }

      private:
        nlohmann::json data_ = nlohmann::json::object();
    };

} // namespace traceql::artifact
