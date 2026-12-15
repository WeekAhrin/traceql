#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iterator>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>
#include <vector>

namespace traceql::h2 {

    /// @brief Open-addressing hash map with 7-bit H2 control-byte metadata and flat contiguous storage.
    ///        Control byte encoding:
    ///          - 0x80      : empty slot
    ///          - 0xFE      : tombstone (deleted slot)
    ///          - 0x00..0x7F: 7-bit H2 hash tag for an occupied slot
    template <typename K, typename V, typename Hash = std::hash<K>, typename KeyEqual = std::equal_to<K>>
    class FlatHashMap {
      public:
        using key_type = K;
        using mapped_type = V;
        using value_type = std::pair<const K, V>;
        using size_type = size_t;
        using difference_type = std::ptrdiff_t;
        using hasher = Hash;
        using key_equal = KeyEqual;

      private:
        static constexpr uint8_t kEmpty = 0x80;
        static constexpr uint8_t kTombstone = 0xFE;
        static constexpr size_t kMinCapacity = 16;

        struct Slot {
            alignas(value_type) std::byte data[sizeof(value_type)];
        };

        template <bool IsConst>
        class IteratorImpl {
          public:
            using iterator_category = std::forward_iterator_tag;
            using value_type = FlatHashMap::value_type;
            using difference_type = std::ptrdiff_t;
            using pointer = std::conditional_t<IsConst, const value_type *, value_type *>;
            using reference = std::conditional_t<IsConst, const value_type &, value_type &>;

            IteratorImpl() noexcept = default;

            template <bool OtherConst, typename = std::enable_if_t<IsConst && !OtherConst>>
            IteratorImpl(const IteratorImpl<OtherConst> &other) noexcept
                : ctrl_(other.ctrl_), slots_(other.slots_), idx_(other.idx_), cap_(other.cap_) {}

            reference operator*() const noexcept {
                return *slot_ptr(idx_);
            }

            pointer operator->() const noexcept {
                return slot_ptr(idx_);
            }

            IteratorImpl &operator++() noexcept {
                ++idx_;
                advance_to_occupied();
                return *this;
            }

            IteratorImpl operator++(int) noexcept {
                IteratorImpl tmp = *this;
                ++(*this);
                return tmp;
            }

            friend bool operator==(const IteratorImpl &a, const IteratorImpl &b) noexcept {
                return a.ctrl_ == b.ctrl_ && a.idx_ == b.idx_;
            }

            friend bool operator!=(const IteratorImpl &a, const IteratorImpl &b) noexcept {
                return !(a == b);
            }

          private:
            friend class FlatHashMap;
            friend class IteratorImpl<true>;

            using CtrlPtr = const uint8_t *;
            using SlotPtr = std::conditional_t<IsConst, const Slot *, Slot *>;

            IteratorImpl(CtrlPtr ctrl, SlotPtr slots, size_t idx, size_t cap) noexcept
                : ctrl_(ctrl), slots_(slots), idx_(idx), cap_(cap) {
                advance_to_occupied();
            }

            void advance_to_occupied() noexcept {
                while (idx_ < cap_ && (ctrl_[idx_] & 0x80u) != 0u) {
                    ++idx_;
                }
            }

            pointer slot_ptr(size_t i) const noexcept {
                return std::launder(reinterpret_cast<pointer>(slots_[i].data));
            }

            CtrlPtr ctrl_{nullptr};
            SlotPtr slots_{nullptr};
            size_t idx_{0};
            size_t cap_{0};
        };

      public:
        using iterator = IteratorImpl<false>;
        using const_iterator = IteratorImpl<true>;

        FlatHashMap() = default;

        explicit FlatHashMap(size_t initial_capacity) {
            reserve(initial_capacity);
        }

        FlatHashMap(const FlatHashMap &other)
            : ctrl_(other.ctrl_),
              slots_(other.capacity_),
              size_(other.size_),
              tombstones_(other.tombstones_),
              capacity_(other.capacity_),
              hasher_(other.hasher_),
              eq_(other.eq_) {
            for (size_t i = 0; i < capacity_; ++i) {
                if ((ctrl_[i] & 0x80u) == 0u) {
                    std::construct_at(slot_ptr(i), *other.slot_ptr(i));
                }
            }
        }

        FlatHashMap(FlatHashMap &&other) noexcept
            : ctrl_(std::move(other.ctrl_)),
              slots_(std::move(other.slots_)),
              size_(other.size_),
              tombstones_(other.tombstones_),
              capacity_(other.capacity_),
              hasher_(std::move(other.hasher_)),
              eq_(std::move(other.eq_)) {
            other.size_ = 0;
            other.tombstones_ = 0;
            other.capacity_ = 0;
        }

        FlatHashMap &operator=(const FlatHashMap &other) {
            if (this != &other) {
                FlatHashMap tmp(other);
                swap(tmp);
            }
            return *this;
        }

        FlatHashMap &operator=(FlatHashMap &&other) noexcept {
            if (this != &other) {
                destroy_all();
                ctrl_ = std::move(other.ctrl_);
                slots_ = std::move(other.slots_);
                size_ = other.size_;
                tombstones_ = other.tombstones_;
                capacity_ = other.capacity_;
                hasher_ = std::move(other.hasher_);
                eq_ = std::move(other.eq_);
                other.size_ = 0;
                other.tombstones_ = 0;
                other.capacity_ = 0;
            }
            return *this;
        }

        ~FlatHashMap() {
            destroy_all();
        }

        void swap(FlatHashMap &other) noexcept {
            using std::swap;
            swap(ctrl_, other.ctrl_);
            swap(slots_, other.slots_);
            swap(size_, other.size_);
            swap(tombstones_, other.tombstones_);
            swap(capacity_, other.capacity_);
            swap(hasher_, other.hasher_);
            swap(eq_, other.eq_);
        }

        [[nodiscard]] iterator begin() noexcept {
            return iterator(ctrl_.data(), slots_.data(), 0, capacity_);
        }

        [[nodiscard]] const_iterator begin() const noexcept {
            return const_iterator(ctrl_.data(), slots_.data(), 0, capacity_);
        }

        [[nodiscard]] const_iterator cbegin() const noexcept {
            return begin();
        }

        [[nodiscard]] iterator end() noexcept {
            return iterator(ctrl_.data(), slots_.data(), capacity_, capacity_);
        }

        [[nodiscard]] const_iterator end() const noexcept {
            return const_iterator(ctrl_.data(), slots_.data(), capacity_, capacity_);
        }

        [[nodiscard]] const_iterator cend() const noexcept {
            return end();
        }

        [[nodiscard]] size_t size() const noexcept {
            return size_;
        }

        [[nodiscard]] bool empty() const noexcept {
            return size_ == 0;
        }

        [[nodiscard]] size_t capacity() const noexcept {
            return capacity_;
        }

        void clear() noexcept {
            destroy_all();
            if (!ctrl_.empty()) {
                std::fill(ctrl_.begin(), ctrl_.end(), kEmpty);
            }
            size_ = 0;
            tombstones_ = 0;
        }

        void reserve(size_t count) {
            if (count == 0) {
                return;
            }
            const size_t min_cap = std::max(kMinCapacity, next_power_of_two((count * 8 + 6) / 7));
            if (min_cap > capacity_) {
                rehash(min_cap);
            }
        }

        [[nodiscard]] iterator find(const K &key) {
            const size_t idx = find_index(key);
            return idx == capacity_ ? end() : iterator(ctrl_.data(), slots_.data(), idx, capacity_);
        }

        [[nodiscard]] const_iterator find(const K &key) const {
            const size_t idx = find_index(key);
            return idx == capacity_ ? end() : const_iterator(ctrl_.data(), slots_.data(), idx, capacity_);
        }

        [[nodiscard]] bool contains(const K &key) const {
            return find_index(key) != capacity_;
        }

        template <typename KArg, typename VArg>
            requires std::is_constructible_v<K, KArg &&> && std::is_constructible_v<V, VArg &&>
        std::pair<iterator, bool> emplace(KArg &&key_arg, VArg &&val_arg) {
            if constexpr (std::is_same_v<std::decay_t<KArg>, K>) {
                return emplace_with_key(std::forward<KArg>(key_arg), std::forward<VArg>(val_arg));
            } else {
                K key(std::forward<KArg>(key_arg));
                return emplace_with_key(std::move(key), std::forward<VArg>(val_arg));
            }
        }

        template <typename... Args>
            requires (sizeof...(Args) != 2)
        std::pair<iterator, bool> emplace(Args &&...args) {
            alignas(value_type) std::byte tmp_buf[sizeof(value_type)];
            value_type *tmp = std::construct_at(reinterpret_cast<value_type *>(tmp_buf), std::forward<Args>(args)...);
            struct Guard {
                value_type *ptr;
                ~Guard() { std::destroy_at(ptr); }
            } guard{tmp};

            ensure_capacity_for_insert();
            const uint64_t h = hash_key(tmp->first);
            const uint8_t h2 = make_h2(h);
            auto [idx, found] = find_slot_for_insert(tmp->first, h, h2);
            if (found) {
                return {iterator(ctrl_.data(), slots_.data(), idx, capacity_), false};
            }
            if (ctrl_[idx] == kTombstone) {
                --tombstones_;
            }
            ctrl_[idx] = h2;
            std::construct_at(slot_ptr(idx), std::move(const_cast<K &>(tmp->first)), std::move(tmp->second));
            ++size_;
            return {iterator(ctrl_.data(), slots_.data(), idx, capacity_), true};
        }

        template <typename M>
        std::pair<iterator, bool> insert_or_assign(const K &key, M &&obj) {
            ensure_capacity_for_insert();
            const uint64_t h = hash_key(key);
            const uint8_t h2 = make_h2(h);
            auto [idx, found] = find_slot_for_insert(key, h, h2);
            if (found) {
                slot_ptr(idx)->second = std::forward<M>(obj);
                return {iterator(ctrl_.data(), slots_.data(), idx, capacity_), false};
            }
            if (ctrl_[idx] == kTombstone) {
                --tombstones_;
            }
            ctrl_[idx] = h2;
            std::construct_at(slot_ptr(idx), std::piecewise_construct, std::forward_as_tuple(key),
                              std::forward_as_tuple(std::forward<M>(obj)));
            ++size_;
            return {iterator(ctrl_.data(), slots_.data(), idx, capacity_), true};
        }

        template <typename M>
        std::pair<iterator, bool> insert_or_assign(K &&key, M &&obj) {
            ensure_capacity_for_insert();
            const uint64_t h = hash_key(key);
            const uint8_t h2 = make_h2(h);
            auto [idx, found] = find_slot_for_insert(key, h, h2);
            if (found) {
                slot_ptr(idx)->second = std::forward<M>(obj);
                return {iterator(ctrl_.data(), slots_.data(), idx, capacity_), false};
            }
            if (ctrl_[idx] == kTombstone) {
                --tombstones_;
            }
            ctrl_[idx] = h2;
            std::construct_at(slot_ptr(idx), std::piecewise_construct, std::forward_as_tuple(std::move(key)),
                              std::forward_as_tuple(std::forward<M>(obj)));
            ++size_;
            return {iterator(ctrl_.data(), slots_.data(), idx, capacity_), true};
        }

        V &operator[](const K &key) {
            ensure_capacity_for_insert();
            const uint64_t h = hash_key(key);
            const uint8_t h2 = make_h2(h);
            auto [idx, found] = find_slot_for_insert(key, h, h2);
            if (found) {
                return slot_ptr(idx)->second;
            }
            if (ctrl_[idx] == kTombstone) {
                --tombstones_;
            }
            ctrl_[idx] = h2;
            value_type *p = std::construct_at(slot_ptr(idx), std::piecewise_construct, std::forward_as_tuple(key),
                                              std::forward_as_tuple());
            ++size_;
            return p->second;
        }

        V &operator[](K &&key) {
            ensure_capacity_for_insert();
            const uint64_t h = hash_key(key);
            const uint8_t h2 = make_h2(h);
            auto [idx, found] = find_slot_for_insert(key, h, h2);
            if (found) {
                return slot_ptr(idx)->second;
            }
            if (ctrl_[idx] == kTombstone) {
                --tombstones_;
            }
            ctrl_[idx] = h2;
            value_type *p = std::construct_at(slot_ptr(idx), std::piecewise_construct,
                                              std::forward_as_tuple(std::move(key)), std::forward_as_tuple());
            ++size_;
            return p->second;
        }

        bool erase(const K &key) {
            const size_t idx = find_index(key);
            if (idx == capacity_) {
                return false;
            }
            std::destroy_at(slot_ptr(idx));
            ctrl_[idx] = kTombstone;
            --size_;
            ++tombstones_;
            return true;
        }

        iterator erase(const_iterator pos) {
            const size_t idx = pos.idx_;
            if (idx >= capacity_ || (ctrl_[idx] & 0x80u) != 0u) {
                return end();
            }
            std::destroy_at(slot_ptr(idx));
            ctrl_[idx] = kTombstone;
            --size_;
            ++tombstones_;
            return iterator(ctrl_.data(), slots_.data(), idx + 1, capacity_);
        }

      private:
        [[nodiscard]] value_type *slot_ptr(size_t idx) noexcept {
            return std::launder(reinterpret_cast<value_type *>(slots_[idx].data));
        }

        [[nodiscard]] const value_type *slot_ptr(size_t idx) const noexcept {
            return std::launder(reinterpret_cast<const value_type *>(slots_[idx].data));
        }

        [[nodiscard]] uint64_t hash_key(const K &key) const {
            uint64_t h = static_cast<uint64_t>(hasher_(key));
            // Mix bits so identity hashes (e.g., std::hash<size_t>) distribute well across H1 and H2.
            h ^= h >> 33;
            h *= 0xff51afd7ed558ccdULL;
            h ^= h >> 33;
            return h;
        }

        [[nodiscard]] static constexpr uint8_t make_h2(uint64_t h) noexcept {
            return static_cast<uint8_t>((h >> 57) & 0x7Fu);
        }

        [[nodiscard]] static constexpr size_t next_power_of_two(size_t n) noexcept {
            size_t p = 1;
            while (p < n) {
                p <<= 1;
            }
            return p;
        }

        void destroy_all() noexcept {
            if (size_ == 0) {
                return;
            }
            for (size_t i = 0; i < capacity_; ++i) {
                if ((ctrl_[i] & 0x80u) == 0u) {
                    std::destroy_at(slot_ptr(i));
                }
            }
        }

        [[nodiscard]] size_t find_index(const K &key) const {
            if (size_ == 0 || capacity_ == 0) {
                return capacity_;
            }
            const uint64_t h = hash_key(key);
            const uint8_t h2 = make_h2(h);
            const size_t mask = capacity_ - 1;
            size_t idx = static_cast<size_t>(h) & mask;
            for (size_t probe = 0; probe < capacity_; ++probe) {
                const uint8_t c = ctrl_[idx];
                if (c == kEmpty) {
                    return capacity_;
                }
                if (c == h2 && eq_(slot_ptr(idx)->first, key)) {
                    return idx;
                }
                idx = (idx + 1) & mask;
            }
            return capacity_;
        }

        [[nodiscard]] std::pair<size_t, bool> find_slot_for_insert(const K &key, uint64_t h, uint8_t h2) const {
            const size_t mask = capacity_ - 1;
            size_t idx = static_cast<size_t>(h) & mask;
            size_t first_tombstone = capacity_;
            for (size_t probe = 0; probe < capacity_; ++probe) {
                const uint8_t c = ctrl_[idx];
                if (c == kEmpty) {
                    return {first_tombstone != capacity_ ? first_tombstone : idx, false};
                }
                if (c == kTombstone) {
                    if (first_tombstone == capacity_) {
                        first_tombstone = idx;
                    }
                } else if (c == h2 && eq_(slot_ptr(idx)->first, key)) {
                    return {idx, true};
                }
                idx = (idx + 1) & mask;
            }
            return {first_tombstone, false};
        }

        void ensure_capacity_for_insert() {
            if (capacity_ == 0) {
                rehash(kMinCapacity);
                return;
            }
            if ((size_ + tombstones_ + 1) * 8 > capacity_ * 7) {
                const size_t new_cap = (size_ * 2 >= capacity_) ? (capacity_ * 2) : capacity_;
                rehash(new_cap);
            }
        }

        void rehash(size_t new_cap) {
            std::vector<uint8_t> new_ctrl(new_cap, kEmpty);
            std::vector<Slot> new_slots(new_cap);
            const size_t mask = new_cap - 1;

            for (size_t i = 0; i < capacity_; ++i) {
                if ((ctrl_[i] & 0x80u) != 0u) {
                    continue;
                }
                value_type *old_val = slot_ptr(i);
                const uint64_t h = hash_key(old_val->first);
                const uint8_t h2 = make_h2(h);
                size_t idx = static_cast<size_t>(h) & mask;
                while (new_ctrl[idx] != kEmpty) {
                    idx = (idx + 1) & mask;
                }
                new_ctrl[idx] = h2;
                std::construct_at(std::launder(reinterpret_cast<value_type *>(new_slots[idx].data)),
                                  std::move(const_cast<K &>(old_val->first)), std::move(old_val->second));
                std::destroy_at(old_val);
            }

            ctrl_ = std::move(new_ctrl);
            slots_ = std::move(new_slots);
            capacity_ = new_cap;
            tombstones_ = 0;
        }

        template <typename KRef, typename VArg>
        std::pair<iterator, bool> emplace_with_key(KRef &&key, VArg &&val_arg) {
            ensure_capacity_for_insert();
            const uint64_t h = hash_key(key);
            const uint8_t h2 = make_h2(h);
            auto [idx, found] = find_slot_for_insert(key, h, h2);
            if (found) {
                return {iterator(ctrl_.data(), slots_.data(), idx, capacity_), false};
            }
            if (ctrl_[idx] == kTombstone) {
                --tombstones_;
            }
            ctrl_[idx] = h2;
            std::construct_at(slot_ptr(idx), std::piecewise_construct,
                              std::forward_as_tuple(std::forward<KRef>(key)),
                              std::forward_as_tuple(std::forward<VArg>(val_arg)));
            ++size_;
            return {iterator(ctrl_.data(), slots_.data(), idx, capacity_), true};
        }

        std::vector<uint8_t> ctrl_;
        std::vector<Slot> slots_;
        size_t size_{0};
        size_t tombstones_{0};
        size_t capacity_{0};
        [[no_unique_address]] Hash hasher_{};
        [[no_unique_address]] KeyEqual eq_{};
    };

} // namespace traceql::h2
