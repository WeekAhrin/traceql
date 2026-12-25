// Minimal freestanding Linux _start + .init_array runner for -nostdlib builds.

#include "traceql_interpose/provider_kit.h"

#ifdef TRACEQL_PROVIDE_CRT_START
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))

typedef void (*tq_init_fn_t)(void);
extern tq_init_fn_t __init_array_start[] __attribute__((weak));
extern tq_init_fn_t __init_array_end[] __attribute__((weak));
extern void tq_prov_exit_group(int code);
extern int main(void);

TRACEQL_PROVIDER_FN(void, _tq_run_init_array, void) {
    if (__init_array_start && __init_array_end) {
        for (tq_init_fn_t *fn = __init_array_start; fn < __init_array_end; ++fn) {
            if (*fn) {
                (*fn)();
            }
        }
    }
}

__attribute__((naked, noreturn, visibility("default")))
void _start(void) {
#if defined(__x86_64__)
    __asm__ __volatile__(
        "xorl %%ebp, %%ebp\n"
        "andq $-16, %%rsp\n"
        "call _tq_run_init_array\n"
        "call main\n"
        "movl %%eax, %%edi\n"
        "call tq_prov_exit_group\n"
        ::: "memory");
#elif defined(__aarch64__)
    __asm__ __volatile__(
        "mov x29, xzr\n"
        "bl _tq_run_init_array\n"
        "bl main\n"
        "bl tq_prov_exit_group\n"
        ::: "memory");
#endif
}

#endif
#endif
