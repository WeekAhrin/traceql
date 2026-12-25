// Minimal Win64 direct-PEB anti-debug provider (zero kernel32 import).

#include "traceql_interpose/provider_kit.h"

#include <stddef.h>
#include <stdint.h>

extern void tq_prov_wipe_stack(size_t bytes);

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))

TRACEQL_PROVIDER_FN(int, tq_prov_win_is_debugger_present, void) {
    uint64_t peb_addr = 0;
#if defined(__clang__) || defined(__GNUC__)
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb_addr));
#elif defined(_MSC_VER)
    peb_addr = __readgsqword(0x60);
#endif
    int being_debugged = 0;
    if (peb_addr != 0) {
        const volatile uint8_t *peb = (const volatile uint8_t *)peb_addr;
        being_debugged = (peb[2] != 0) ? 1 : 0;
    }
    tq_prov_wipe_stack(64U);
    return being_debugged;
}

TRACEQL_PROVIDER_FN(void *, tq_prov_win_get_current_process, void) {
    return (void *)(intptr_t)-1;
}

#endif
