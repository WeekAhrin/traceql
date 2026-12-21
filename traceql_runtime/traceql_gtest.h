#pragma once

/// @file traceql_gtest.h
/// @brief Header-only GoogleTest listener that automatically brackets every test
///        in a zero-alloc TraceQLRuntime zone (`Suite.Test`).
///
/// Usage (with custom main):
///   #include "traceql_runtime/traceql_gtest.h"
///   int main(int argc, char **argv) {
///     ::testing::InitGoogleTest(&argc, argv);
///     traceql::installGTestListener();
///     return RUN_ALL_TESTS();
///   }
///
/// Usage (with GTest::gtest_main — no main() edit needed):
///   #include "traceql_runtime/traceql_gtest.h"
///   TRACEQL_GTEST_AUTO_REGISTER();

#include "traceql_runtime/traceql_runtime.h"

#include <gtest/gtest.h>

#include <chrono>
#include <string>
#include <vector>

namespace traceql {

    /// @brief GoogleTest event listener recording per-test TraceQLRuntime zones.
    class TraceqlGTestListener final : public ::testing::EmptyTestEventListener {
      public:
        void OnTestStart(const ::testing::TestInfo &info) override {
            std::string name = info.test_suite_name();
            name.push_back('.');
            name += info.name();
            name_stack_.push_back(std::move(name));
            __traceql_zone_enter(name_stack_.back().c_str());
        }

        void OnTestEnd(const ::testing::TestInfo & /*info*/) override {
            __traceql_zone_exit();
            if (!name_stack_.empty()) {
                name_stack_.pop_back();
            }
        }

      private:
        // Stores zone strings alive until process exit so TraceQLRuntime pointers remain valid.
        std::vector<std::string> name_stack_;
    };

    /// @brief Installs TraceqlGTestListener once into the active GoogleTest runner.
    inline void installGTestListener() {
        static bool installed = false;
        if (installed) {
            return;
        }
        installed = true;
        auto &listeners = ::testing::UnitTest::GetInstance()->listeners();
        listeners.Append(new TraceqlGTestListener());
    }

} // namespace traceql

/// @brief Optional per-test latency assertion (fails the GoogleTest if elapsed time exceeds `max_ms`).
#define TRACEQL_GTEST_BUDGET_MS(max_ms)                                                                                \
    const auto _tq_budget_start_ = ::std::chrono::steady_clock::now();                                                 \
    struct _TqBudgetGuard {                                                                                            \
        ::std::chrono::steady_clock::time_point start;                                                                 \
        double limit_ms;                                                                                               \
        ~_TqBudgetGuard() {                                                                                            \
            const double elapsed_ms =                                                                                  \
                ::std::chrono::duration<double, ::std::milli>(::std::chrono::steady_clock::now() - start).count();     \
            EXPECT_LE(elapsed_ms, limit_ms) << "TraceQL latency budget exceeded";                                      \
        }                                                                                                              \
    } _tq_budget_guard_{_tq_budget_start_, static_cast<double>(max_ms)}

/// @brief Automatically registers TraceqlGTestListener at startup (works with GTest::gtest_main).
#define TRACEQL_GTEST_AUTO_REGISTER()                                                                                  \
    namespace {                                                                                                        \
        const bool _traceql_gtest_listener_registered_ = ([]() {                                                       \
            ::traceql::installGTestListener();                                                                         \
            return true;                                                                                               \
        })();                                                                                                          \
    }
