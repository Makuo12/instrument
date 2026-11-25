#include "fuzzbiosis_mem_track.h"
#include <cstdlib>
#include <new>


/* --- new/delete operators ----*/
extern "C" void *__fuzzbiosis_Znwm(std::size_t sz) {
    if (sz == 0)
        sz = 1; // Ensure a unique, non-null pointer is returned
    void *p = std::malloc(sz);
    if (!p) throw std::bad_alloc();
    __fuzzbiosis_track_heap(p);
    return p;
}

extern "C" void *__fuzzbiosis_Znam(std::size_t sz) {
    return __fuzzbiosis_Znwm(sz);
}

extern "C" void *__fuzzbiosis_ZnwmRKSt9nothrow_t(std::size_t n, const std::nothrow_t &) noexcept
{
    void *p = std::malloc(n ? n : 1); // the nothrow variant returns NULL instead
    if (p)
        __fuzzbiosis_track_heap(p);
    return p;
}

extern "C" void __fuzzbiosis_ZdlPv(void *p) noexcept { __fuzzbiosis_free(p); }
extern "C" void __fuzzbiosis_ZdaPv(void *p) noexcept { __fuzzbiosis_free(p); }
extern "C" void __fuzzbiosis_ZdlPvm(void *p, std::size_t) noexcept { __fuzzbiosis_free(p); }
extern "C" void __fuzzbiosis_ZdaPvm(void *p, std::size_t) noexcept { __fuzzbiosis_free(p); }

extern "C" void *__fuzzbiosis_ZnamRKSt9nothrow_t(std::size_t n,
                                                 const std::nothrow_t &t) noexcept
{
    return __fuzzbiosis_ZnwmRKSt9nothrow_t(n, t); // new[] (nothrow)
}
extern "C" void __fuzzbiosis_ZdlPvRKSt9nothrow_t(void *p, const std::nothrow_t &) noexcept
{
    __fuzzbiosis_free(p); // delete (nothrow)
}
extern "C" void __fuzzbiosis_ZdaPvRKSt9nothrow_t(void *p, const std::nothrow_t &) noexcept
{
    __fuzzbiosis_free(p); // delete[] (nothrow)
}