#pragma once

#include <string>
#include <string_view>

namespace traceql::config_detail {

    std::string toLowerAscii(std::string_view s);
    bool equalsIgnoreCaseAscii(std::string_view a, std::string_view b) noexcept;
    bool containsIgnoreCaseAscii(std::string_view haystack, std::string_view needle) noexcept;
    std::string_view trimAscii(std::string_view s) noexcept;
    std::string_view canonicalAbiName(std::string_view name) noexcept;
    std::string_view inferAbiNameFromTripleNoexcept(std::string_view triple) noexcept;
    std::string normalizeSlashes(std::string_view s);

} // namespace traceql::config_detail
