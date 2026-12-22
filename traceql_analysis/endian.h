#pragma once

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>

namespace traceql::endian {

  /// @brief Byte/word ordering layouts encountered in binary images and IR constants.
  enum class EndianOrder : uint8_t {
    Little = 0,
    Big,
    WordSwap32,
    HalfSwap16,
    PdpMiddle,
  };

  inline constexpr std::array<EndianOrder, 2> kOrders16 = {EndianOrder::Little, EndianOrder::Big};
  inline constexpr std::array<EndianOrder, 4> kOrders32 = {
      EndianOrder::Little, EndianOrder::Big, EndianOrder::HalfSwap16, EndianOrder::PdpMiddle};
  inline constexpr std::array<EndianOrder, 5> kOrders64 = {
      EndianOrder::Little, EndianOrder::Big, EndianOrder::WordSwap32, EndianOrder::HalfSwap16,
      EndianOrder::PdpMiddle};

  [[nodiscard]] constexpr uint16_t bswap16(uint16_t v) noexcept {
    return static_cast<uint16_t>((v >> 8) | (v << 8));
  }

  [[nodiscard]] constexpr uint32_t bswap32(uint32_t v) noexcept {
    return ((v & 0x000000ffu) << 24) | ((v & 0x0000ff00u) << 8) |
           ((v & 0x00ff0000u) >> 8) | ((v & 0xff000000u) >> 24);
  }

  [[nodiscard]] constexpr uint64_t bswap64(uint64_t v) noexcept {
    return ((v & 0x00000000000000ffULL) << 56) | ((v & 0x000000000000ff00ULL) << 40) |
           ((v & 0x0000000000ff0000ULL) << 24) | ((v & 0x00000000ff000000ULL) << 8) |
           ((v & 0x000000ff00000000ULL) >> 8) | ((v & 0x0000ff0000000000ULL) >> 24) |
           ((v & 0x00ff000000000000ULL) >> 40) | ((v & 0xff00000000000000ULL) >> 56);
  }

  /// @brief Swaps the low and high 32-bit words of a 64-bit integer.
  [[nodiscard]] constexpr uint64_t wordSwap64(uint64_t v) noexcept {
    return (v >> 32) | (v << 32);
  }

  /// @brief Swaps the low and high 16-bit halves of a 32-bit integer.
  [[nodiscard]] constexpr uint32_t halfSwap32(uint32_t v) noexcept {
    return (v >> 16) | (v << 16);
  }

  /// @brief PDP-11 middle-endian swap: swaps bytes inside each 16-bit half.
  [[nodiscard]] constexpr uint32_t pdpSwap32(uint32_t v) noexcept {
    return ((v & 0x00ff00ffu) << 8) | ((v & 0xff00ff00u) >> 8);
  }

  [[nodiscard]] constexpr uint16_t readLE16(std::span<const uint8_t> b) noexcept {
    return b.size() < 2 ? 0u
                        : static_cast<uint16_t>(static_cast<uint16_t>(b[0]) |
                                                (static_cast<uint16_t>(b[1]) << 8));
  }

  [[nodiscard]] constexpr uint32_t readLE32(std::span<const uint8_t> b) noexcept {
    return b.size() < 4 ? 0u
                        : static_cast<uint32_t>(b[0]) | (static_cast<uint32_t>(b[1]) << 8) |
                              (static_cast<uint32_t>(b[2]) << 16) |
                              (static_cast<uint32_t>(b[3]) << 24);
  }

  [[nodiscard]] constexpr uint64_t readLE64(std::span<const uint8_t> b) noexcept {
    return b.size() < 8 ? 0ULL
                        : static_cast<uint64_t>(b[0]) | (static_cast<uint64_t>(b[1]) << 8) |
                              (static_cast<uint64_t>(b[2]) << 16) |
                              (static_cast<uint64_t>(b[3]) << 24) |
                              (static_cast<uint64_t>(b[4]) << 32) |
                              (static_cast<uint64_t>(b[5]) << 40) |
                              (static_cast<uint64_t>(b[6]) << 48) |
                              (static_cast<uint64_t>(b[7]) << 56);
  }

  [[nodiscard]] constexpr uint16_t readBE16(std::span<const uint8_t> b) noexcept {
    return b.size() < 2 ? 0u
                        : static_cast<uint16_t>((static_cast<uint16_t>(b[0]) << 8) |
                                                static_cast<uint16_t>(b[1]));
  }

  [[nodiscard]] constexpr uint32_t readBE32(std::span<const uint8_t> b) noexcept {
    return b.size() < 4 ? 0u
                        : (static_cast<uint32_t>(b[0]) << 24) |
                              (static_cast<uint32_t>(b[1]) << 16) |
                              (static_cast<uint32_t>(b[2]) << 8) | static_cast<uint32_t>(b[3]);
  }

  [[nodiscard]] constexpr uint64_t readBE64(std::span<const uint8_t> b) noexcept {
    return b.size() < 8 ? 0ULL
                        : (static_cast<uint64_t>(b[0]) << 56) |
                              (static_cast<uint64_t>(b[1]) << 48) |
                              (static_cast<uint64_t>(b[2]) << 40) |
                              (static_cast<uint64_t>(b[3]) << 32) |
                              (static_cast<uint64_t>(b[4]) << 24) |
                              (static_cast<uint64_t>(b[5]) << 16) |
                              (static_cast<uint64_t>(b[6]) << 8) | static_cast<uint64_t>(b[7]);
  }

  /// @brief Reorders an unsigned integer (16/32/64-bit) using an involutive transform.
  template <typename T>
  [[nodiscard]] constexpr T applyOrder(T value, EndianOrder order) noexcept {
    static_assert(std::is_same_v<T, uint16_t> || std::is_same_v<T, uint32_t> ||
                      std::is_same_v<T, uint64_t>,
                  "T must be uint16_t, uint32_t, or uint64_t");
    if constexpr (sizeof(T) == 2) {
      return (order == EndianOrder::Big || order == EndianOrder::PdpMiddle) ? bswap16(value) : value;
    } else if constexpr (sizeof(T) == 4) {
      switch (order) {
        case EndianOrder::Big:
          return bswap32(value);
        case EndianOrder::HalfSwap16:
          return halfSwap32(value);
        case EndianOrder::PdpMiddle:
          return pdpSwap32(value);
        case EndianOrder::Little:
        case EndianOrder::WordSwap32:
          return value;
      }
      return value;
    } else {
      switch (order) {
        case EndianOrder::Big:
          return bswap64(value);
        case EndianOrder::WordSwap32:
          return wordSwap64(value);
        case EndianOrder::HalfSwap16:
          return (static_cast<uint64_t>(halfSwap32(static_cast<uint32_t>(value >> 32))) << 32) |
                 halfSwap32(static_cast<uint32_t>(value));
        case EndianOrder::PdpMiddle:
          return (static_cast<uint64_t>(pdpSwap32(static_cast<uint32_t>(value >> 32))) << 32) |
                 pdpSwap32(static_cast<uint32_t>(value));
        case EndianOrder::Little:
          return value;
      }
      return value;
    }
  }

  /// @brief Decodes a 16/32/64-bit unsigned integer from bytes using the specified order.
  template <typename T>
  [[nodiscard]] constexpr T readWithOrder(std::span<const uint8_t> b, EndianOrder order) noexcept {
    static_assert(std::is_same_v<T, uint16_t> || std::is_same_v<T, uint32_t> ||
                      std::is_same_v<T, uint64_t>,
                  "T must be uint16_t, uint32_t, or uint64_t");
    if (b.size() < sizeof(T)) {
      return 0;
    }
    if constexpr (sizeof(T) == 2) {
      return applyOrder<uint16_t>(readLE16(b), order);
    } else if constexpr (sizeof(T) == 4) {
      return applyOrder<uint32_t>(readLE32(b), order);
    } else {
      return applyOrder<uint64_t>(readLE64(b), order);
    }
  }

  /// @brief Encodes a 16/32/64-bit unsigned integer into a fixed byte array.
  template <typename T>
  [[nodiscard]] constexpr std::array<uint8_t, sizeof(T)> encodeWithOrder(
      T value, EndianOrder order) noexcept {
    const T ordered = applyOrder<T>(value, order);
    std::array<uint8_t, sizeof(T)> out{};
    for (size_t i = 0; i < sizeof(T); ++i) {
      out[i] = static_cast<uint8_t>((ordered >> (i * 8u)) & 0xffu);
    }
    return out;
  }

  /// @brief Checks whether the prefix of @p data matches @p pattern under any supported order.
  ///        Patterns whose length is a multiple of 4/8 bytes are also tested word-swapped.
  [[nodiscard]] constexpr bool matchesAnyOrder(std::span<const uint8_t> data,
                                               std::span<const uint8_t> pattern,
                                               EndianOrder* out_order = nullptr) noexcept {
    if (pattern.empty() || data.size() < pattern.size()) {
      return false;
    }
    auto setOrder = [&](EndianOrder o) noexcept {
      if (out_order != nullptr) {
        *out_order = o;
      }
      return true;
    };
    auto testOrder = [&](EndianOrder o, size_t unit) noexcept {
      for (size_t i = 0; i < pattern.size(); ++i) {
        const size_t base = (i / unit) * unit;
        const size_t off = i % unit;
        const size_t mapped = (o == EndianOrder::Big)
                                  ? (unit - 1u - off)
                                  : ((o == EndianOrder::HalfSwap16 && unit >= 4)
                                         ? (off ^ 2u)
                                         : ((o == EndianOrder::PdpMiddle && unit >= 2)
                                                ? (off ^ 1u)
                                                : ((o == EndianOrder::WordSwap32 && unit == 8)
                                                       ? (off ^ 4u)
                                                       : off)));
        if (data[i] != pattern[base + mapped]) {
          return false;
        }
      }
      return true;
    };
    if (testOrder(EndianOrder::Little, 1)) {
      return setOrder(EndianOrder::Little);
    }
    const size_t unit = (pattern.size() % 8 == 0)
                            ? 8u
                            : ((pattern.size() % 4 == 0) ? 4u : ((pattern.size() % 2 == 0) ? 2u : 1u));
    if (unit == 1) {
      return false;
    }
    if (testOrder(EndianOrder::Big, unit)) {
      return setOrder(EndianOrder::Big);
    }
    if (unit == 8 && testOrder(EndianOrder::WordSwap32, unit)) {
      return setOrder(EndianOrder::WordSwap32);
    }
    if (unit >= 4 && testOrder(EndianOrder::HalfSwap16, unit)) {
      return setOrder(EndianOrder::HalfSwap16);
    }
    if (testOrder(EndianOrder::PdpMiddle, unit)) {
      return setOrder(EndianOrder::PdpMiddle);
    }
    return false;
  }

  /// @brief Checks XOR-differential invariant: (data[i] ^ data[i+1]) == (pattern[i] ^ pattern[i+1]).
  ///        Invariant under constant single-byte XOR masking (data[i] = pattern[i] ^ key).
  [[nodiscard]] constexpr bool matchesXorDifferential(std::span<const uint8_t> data,
                                                      std::span<const uint8_t> pattern) noexcept {
    if (pattern.size() < 2 || data.size() < pattern.size()) {
      return false;
    }
    for (size_t i = 0; i + 1 < pattern.size(); ++i) {
      if ((data[i] ^ data[i + 1]) != (pattern[i] ^ pattern[i + 1])) {
        return false;
      }
    }
    return true;
  }

}  // namespace traceql::endian
