// Freestanding monotonic clock provider (replaces std::chrono::steady_clock::now).

#include "traceql_interpose/provider_kit.h"

#include <stdint.h>

extern "C" int tq_prov_clock_gettime(int clk_id, void *ts);

namespace {
struct TqTimespec {
    int64_t tv_sec;
    int64_t tv_nsec;
};
constexpr int kClockMonotonic = 1;
} // namespace

TRACEQL_PROVIDER_FN(int64_t, tq_prov_steady_clock_ns, void) {
    TqTimespec ts{0, 0};
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
    if (tq_prov_clock_gettime(kClockMonotonic, &ts) == 0) {
        return ts.tv_sec * 1000000000LL + ts.tv_nsec;
    }
#endif
    return 0;
}

#ifdef TRACEQL_PROVIDE_CXX_SYMBOLS
extern "C" int64_t _ZNSt6chrono3_V212steady_clock3nowEv(void) {
    return tq_prov_steady_clock_ns();
}
#endif
