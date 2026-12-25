// Freestanding _Unwind_Resume stub provider for -fno-exceptions builds.
// Eliminates the sole remaining libgcc_s.so.1 dependency when third-party static
// libraries emit cleanup landing pads.

#include "traceql_interpose/provider_kit.h"

extern "C" void tq_prov_throw_abort(int code);

TRACEQL_PROVIDER_FN(void, tq_prov_unwind_resume, void *exc) {
    (void)exc;
    tq_prov_throw_abort(134);
    for (;;) {
    }
}

#ifdef TRACEQL_PROVIDE_CXX_SYMBOLS
extern "C" void _Unwind_Resume(void *exc) {
    tq_prov_unwind_resume(exc);
}
#endif
