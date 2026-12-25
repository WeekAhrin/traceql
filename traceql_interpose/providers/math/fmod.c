// Fast bit-exact IEEE-754 fmod / fmodf provider (CLZ multi-bit skipping, zero libm).
// Dedicated 32-bit kernel for fmodf avoids double promotion.

#include "traceql_interpose/provider_kit.h"
#include "traceql_interpose/providers/base/provider_macros.h"
#include "traceql_interpose/providers/math/math_bits.h"

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_fmod, double x, double y) {
    uint64_t ux = tq_d2u(x);
    uint64_t uy = tq_d2u(y);
    const uint64_t sign_x = ux & (1ULL << 63);
    int ex = (int)((ux >> 52) & 0x7ffU);
    int ey = (int)((uy >> 52) & 0x7ffU);

    if (TQ_UNLIKELY((uy << 1) == 0 || ex == 0x7ff ||
                    (ey == 0x7ff && ((uy & ((1ULL << 52) - 1)) != 0)))) {
        return TQ_MATH_NAN;
    }
    if ((ux << 1) == 0 || ey == 0x7ff) {
        return x;
    }

    ux &= (1ULL << 52) - 1;
    uy &= (1ULL << 52) - 1;
    if (ex == 0) {
        const int shift = tq_clz64(ux) - 11;
        ux <<= shift;
        ex = 1 - shift;
    } else {
        ux |= (1ULL << 52);
    }
    if (ey == 0) {
        const int shift = tq_clz64(uy) - 11;
        uy <<= shift;
        ey = 1 - shift;
    } else {
        uy |= (1ULL << 52);
    }

    if (ex < ey || (ex == ey && ux < uy)) {
        return x;
    }
    if (ex == ey && ux == uy) {
        return tq_u2d(sign_x);
    }

    // Multi-bit CLZ normalization loop (musl/LLVM-libc fast exact fmod).
    while (ex > ey) {
        if (ux >= uy) {
            ux -= uy;
            if (ux == 0) {
                return tq_u2d(sign_x);
            }
        }
        int step = tq_clz64(ux) - 11;
        if (step <= 0) {
            step = 1;
        }
        const int max_step = ex - ey;
        if (step > max_step) {
            step = max_step;
        }
        ux <<= step;
        ex -= step;
    }
    if (ux >= uy) {
        ux -= uy;
    }
    if (ux == 0) {
        return tq_u2d(sign_x);
    }
    const int norm = tq_clz64(ux) - 11;
    ux <<= norm;
    ex -= norm;
    if (ex > 0) {
        ux = (ux & ((1ULL << 52) - 1)) | ((uint64_t)ex << 52);
    } else {
        const int shift = 1 - ex;
        ux = (shift < 53) ? (ux >> shift) : 0ULL;
    }
    return tq_u2d(ux | sign_x);
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_fmodf, float x, float y) {
    uint32_t ux = tq_f2u(x);
    uint32_t uy = tq_f2u(y);
    const uint32_t sign_x = ux & (1U << 31);
    int ex = (int)((ux >> 23) & 0xffU);
    int ey = (int)((uy >> 23) & 0xffU);

    if (TQ_UNLIKELY((uy << 1) == 0 || ex == 0xff ||
                    (ey == 0xff && ((uy & ((1U << 23) - 1)) != 0)))) {
        return TQ_MATH_NAN_F;
    }
    if ((ux << 1) == 0 || ey == 0xff) {
        return x;
    }

    ux &= (1U << 23) - 1;
    uy &= (1U << 23) - 1;
    if (ex == 0) {
        const int shift = tq_clz32(ux) - 8;
        ux <<= shift;
        ex = 1 - shift;
    } else {
        ux |= (1U << 23);
    }
    if (ey == 0) {
        const int shift = tq_clz32(uy) - 8;
        uy <<= shift;
        ey = 1 - shift;
    } else {
        uy |= (1U << 23);
    }

    if (ex < ey || (ex == ey && ux < uy)) {
        return x;
    }
    if (ex == ey && ux == uy) {
        return tq_u2f(sign_x);
    }

    while (ex > ey) {
        if (ux >= uy) {
            ux -= uy;
            if (ux == 0) {
                return tq_u2f(sign_x);
            }
        }
        int step = tq_clz32(ux) - 8;
        if (step <= 0) {
            step = 1;
        }
        const int max_step = ex - ey;
        if (step > max_step) {
            step = max_step;
        }
        ux <<= step;
        ex -= step;
    }
    if (ux >= uy) {
        ux -= uy;
    }
    if (ux == 0) {
        return tq_u2f(sign_x);
    }
    const int norm = tq_clz32(ux) - 8;
    ux <<= norm;
    ex -= norm;
    if (ex > 0) {
        ux = (ux & ((1U << 23) - 1)) | ((uint32_t)ex << 23);
    } else {
        const int shift = 1 - ex;
        ux = (shift < 24) ? (ux >> shift) : 0U;
    }
    return tq_u2f(ux | sign_x);
}

#ifdef TRACEQL_PROVIDE_LIBC_SYMBOLS
TQ_NO_BUILTIN double fmod(double x, double y) {
    return tq_prov_fmod(x, y);
}
TQ_NO_BUILTIN float fmodf(float x, float y) {
    return tq_prov_fmodf(x, y);
}
#endif
