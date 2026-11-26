#include "fuzzbiosis_mem_track.h"
#include "fuzzbiosis_log.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <new>

/*
 * Tracks C++ heap blocks (operator new / new[]) allocated during one input
 * and releases the survivors on reset with the matching operator delete /
 * delete[]. Separate from the C heap tracker in fuzzbiosis_mem_track.c.
 *
 * The FuzzbiosisRedirect pass rewrites the target's _Znwm, _Znam, _ZdlPv,
 * ... into the __fuzzbiosis_ functions below. They call the native C++
 * operators: this file is runtime and is NOT built with the pass, so
 * ::operator new here is the real one (libstdc++/libc++, or the target's
 * own replacement if it defines one).
 *
 * Table: same scheme as fuzzbiosis_mem_track.c (open addressing, Fibonacci
 * hashing, linear probing, doubling at half full, backward-shift deletion).
 * Each slot also records whether the block came from new[] (so the reset
 * uses delete[]) and its requested size (for the log).
 *
 * Reset per input, with the other trackers:
 *   __fuzzbiosis_close_open_file_handles();
 *   __fuzzbiosis_free_open_heap();
 *   __fuzzbiosis_free_open_cpp_heap();
 *   __fuzzbiosis_free_open_mmap();
 *   <restore globals>
 * The reset only deallocates: destructors of leftover objects do not run.
 *
 * Tracking is on once __fuzzbiosis_tracking is set (fuzzbiosis_mem_track.c),
 * so objects created by the target's static constructors stay baseline.
 * The table is created on first use.
 *
 * Log (fuzzbiosis_log.h): one line per reset that had to free leftover
 * C++ blocks, with their number and total requested size.
 */

#define FB_EXPORT __attribute__((visibility("default")))

struct cpp_slot
{
    uintptr_t addr; /* 0 = empty slot */
    size_t size;    /* requested size, for the log */
    bool is_array;  /* from new[]: released with delete[] */
};

static KEEP cpp_slot *ctab = nullptr;
static KEEP size_t ctab_cap = 0;      /* power of two */
static KEEP unsigned ctab_shift = 64; /* 64 - log2(cap) */
static KEEP size_t ctab_live = 0;

/* Fibonacci hashing: top bits of p * 2^64/phi. */
static inline size_t cslot_of(uintptr_t p)
{
    return (size_t)((p * 0x9E3779B97F4A7C15ULL) >> ctab_shift);
}

static void ctab_init(size_t cap)
{
    cpp_slot *t = (cpp_slot *)std::calloc(cap, sizeof(cpp_slot)); /* libc */
    if (!t)
    {
        std::perror("fuzzbiosis: C++ heap table");
        std::abort();
    }
    ctab = t;
    ctab_cap = cap;
    ctab_shift = 64 - (unsigned)__builtin_ctzll(cap);
}

static void ctab_insert_raw(uintptr_t p, size_t size, bool is_array)
{
    size_t mask = ctab_cap - 1, i = cslot_of(p);
    while (ctab[i].addr)
    {
        if (ctab[i].addr == p)
            return;
        i = (i + 1) & mask;
    }
    ctab[i].addr = p;
    ctab[i].size = size;
    ctab[i].is_array = is_array;
    ctab_live++;
}

static void ctab_grow(void)
{
    cpp_slot *old = ctab;
    size_t old_cap = ctab_cap;
    ctab_init(old_cap * 2);
    ctab_live = 0;
    for (size_t i = 0; i < old_cap; i++)
        if (old[i].addr)
            ctab_insert_raw(old[i].addr, old[i].size, old[i].is_array);
    std::free(old); /* libc */
}

static inline void ctrack(void *p, size_t size, bool is_array)
{
    if (!__fuzzbiosis_tracking || p == nullptr)
        return;
    if (!ctab)
        ctab_init(1024);
    if ((ctab_live + 1) * 2 > ctab_cap)
        ctab_grow();
    // FB_LOG("alloc for: ctrack: %p", p);
    ctab_insert_raw((uintptr_t)p, size, is_array);
}

/* Removes p if tracked. Returns true if it was. */
static inline bool cuntrack(void *p)
{
    if (!ctab_live || p == nullptr)
        return false;
    uintptr_t key = (uintptr_t)p;
    size_t mask = ctab_cap - 1, i = cslot_of(key);
    while (ctab[i].addr != key)
    {
        if (!ctab[i].addr)
            return false;
        i = (i + 1) & mask;
    }
    /* backward-shift deletion: move later entries of the cluster up */
    size_t j = i;
    for (;;)
    {
        j = (j + 1) & mask;
        if (!ctab[j].addr)
            break;
        size_t home = cslot_of(ctab[j].addr);
        /* can ctab[j] move to i?  yes if home is not cyclically in (i, j] */
        if ((j > i && (home <= i || home > j)) ||
            (j < i && (home <= i && home > j)))
        {
            ctab[i] = ctab[j];
            i = j;
        }
    }
    ctab[i] = cpp_slot{};
    ctab_live--;
    // FB_LOG("untrack for: ctrack: %p", p);
    return true;
}

/* ---- replacements the pass redirects to ------------------------------- */

/* new / new[]: the native operators throw std::bad_alloc on failure; the
   exception passes through untouched and nothing is tracked. */
extern "C" FB_EXPORT void *__fuzzbiosis_Znwm(std::size_t n)
{
    void *p = ::operator new(n);
    ctrack(p, n, false);
    return p;
}

extern "C" FB_EXPORT void *__fuzzbiosis_Znam(std::size_t n)
{
    void *p = ::operator new[](n);
    ctrack(p, n, true);
    return p;
}

extern "C" FB_EXPORT void *
__fuzzbiosis_ZnwmRKSt9nothrow_t(std::size_t n, const std::nothrow_t &) noexcept
{
    void *p = ::operator new(n, std::nothrow);
    ctrack(p, n, false);
    return p;
}

extern "C" FB_EXPORT void *
__fuzzbiosis_ZnamRKSt9nothrow_t(std::size_t n, const std::nothrow_t &) noexcept
{
    void *p = ::operator new[](n, std::nothrow);
    ctrack(p, n, true);
    return p;
}

/* delete / delete[]: a block from before tracking started (baseline) is not
   in the table and is simply deleted. The sized variants call the unsized
   operator, which is always valid for memory from the default new and
   needs no -fsized-deallocation. */
extern "C" FB_EXPORT void __fuzzbiosis_ZdlPv(void *p) noexcept
{
    cuntrack(p);
    ::operator delete(p);
}

extern "C" FB_EXPORT void __fuzzbiosis_ZdaPv(void *p) noexcept
{
    cuntrack(p);
    ::operator delete[](p);
}

extern "C" FB_EXPORT void __fuzzbiosis_ZdlPvm(void *p, std::size_t) noexcept
{
    cuntrack(p);
    ::operator delete(p);
}

extern "C" FB_EXPORT void __fuzzbiosis_ZdaPvm(void *p, std::size_t) noexcept
{
    cuntrack(p);
    ::operator delete[](p);
}

extern "C" FB_EXPORT void
__fuzzbiosis_ZdlPvRKSt9nothrow_t(void *p, const std::nothrow_t &) noexcept
{
    cuntrack(p);
    ::operator delete(p, std::nothrow);
}

extern "C" FB_EXPORT void
__fuzzbiosis_ZdaPvRKSt9nothrow_t(void *p, const std::nothrow_t &) noexcept
{
    cuntrack(p);
    ::operator delete[](p, std::nothrow);
}

/* ---- control ---------------------------------------------------------- */

extern "C" FB_EXPORT int __fuzzbiosis_free_open_cpp_heap(void)
{
    int count = (int)ctab_live;
    if (!ctab_live)
        return 0;
    size_t bytes = 0;
    for (size_t i = 0; i < ctab_cap; i++)
        if (ctab[i].addr)
        {
            void *p = (void *)ctab[i].addr;
            bytes += ctab[i].size;
            if (ctab[i].is_array)
                ::operator delete[](p);
            else
                ::operator delete(p);
            ctab[i] = cpp_slot{};
        }
    ctab_live = 0;
    FB_LOG("reset: freed %d leftover C++ block(s), %zu bytes", count, bytes);
    return count;
}