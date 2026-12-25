// Freestanding C++ exception/abort stub providers (replaces libstdc++ __throw_*).

#include "traceql_interpose/provider_kit.h"

extern "C" void tq_prov_exit_group(int code);

TRACEQL_PROVIDER_FN(void, tq_prov_throw_abort, int code) {
    tq_prov_exit_group(code ? code : 134);
    for (;;) {
    }
}

#ifdef TRACEQL_PROVIDE_CXX_SYMBOLS
extern "C" {
void _ZSt17__throw_bad_allocv(void) { tq_prov_throw_abort(137); }
void _ZSt19__throw_logic_errorPKc(const char *) { tq_prov_throw_abort(134); }
void _ZSt20__throw_length_errorPKc(const char *) { tq_prov_throw_abort(134); }
void _ZSt24__throw_out_of_range_fmtPKcz(const char *, ...) { tq_prov_throw_abort(134); }
void _ZSt25__throw_bad_function_callv(void) { tq_prov_throw_abort(134); }
void _ZSt28__throw_bad_array_new_lengthv(void) { tq_prov_throw_abort(137); }
void _ZSt20__throw_system_errori(int) { tq_prov_throw_abort(134); }
void _ZSt16__throw_bad_castv(void) { tq_prov_throw_abort(134); }
void __cxa_pure_virtual(void) { tq_prov_throw_abort(134); }
void _ZSt9terminatev(void) { tq_prov_throw_abort(134); }
}
#endif
