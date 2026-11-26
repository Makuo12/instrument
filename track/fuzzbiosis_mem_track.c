#define _GNU_SOURCE
#include <errno.h>
#if defined(__linux__)
#include <malloc.h> /* memalign, pvalloc, malloc_usable_size */
#elif defined(__apple__) && defined(__x86_64__)
#include <malloc.h> /* memalign, pvalloc */
#elif defined(__APPLE__) && defined(__aarch64__)
#include <malloc/malloc.h> /* memalign, pvalloc */
#else
#error "unsupported platform"
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include "fuzzbiosis_mem_track.h"
#include "fuzzbiosis_log.h"

/*
 * Tracks heap blocks allocated during one persistent iteration and frees
 * the survivors on reset.
 *
 * The target is compiled with the FuzzbiosisRedirect LLVM pass, which rewrites
 * every use of malloc, calloc, realloc, free, reallocarray, memalign,
 * aligned_alloc, posix_memalign, valloc, pvalloc, strdup, strndup, getline
 * and getdelim into a call to __fuzzbiosis_<name> below. No -Wl,--wrap
 * flags are needed.
 *
 * This file must NOT be compiled with the FuzzbiosisRedirect pass or with
 * CloneGlobalsPass. Because the pass is not applied here, a plain call to
 * malloc/free in this file goes straight to libc, so the bookkeeping never
 * recurses into the wrappers and is never tracked itself.
 *
 * When the target is a shared library, link this file into the fuzzer
 * executable with -rdynamic, so every version of the target library binds
 * to this one copy of the tracking state.
 *
 * Table: open addressing.
 *   - The table is a plain array of the tracked pointers themselves
 *     (8 bytes per slot, 0 = empty), no per-block nodes.
 *   - Home slot by Fibonacci hashing: top bits of p * 2^64/phi, which spreads
 *     16-byte-aligned heap pointers evenly over the slots.
 *   - Collisions by linear probing; the table doubles when more than half
 *     full, so probe sequences stay short and usually stay in one cache line.
 *   - Deletion by backward shift (Knuth's algorithm for linear probing): the
 *     rest of the cluster moves up into the gap, so there are no tombstones
 *     to pile up under heavy malloc/free churn.
 *   - Reset scans the array, frees every entry and zeroes its slot.
 *
 * Tracking switch: __fuzzbiosis_tracking (defined here) is the one switch
 * for all trackers (heap, C++ heap, mappings, streams). The pass only
 * redirects the target's own calls, so nothing else is ever recorded; the
 * switch only keeps out what the target allocates before the harness is
 * set up, mainly C++ static constructors and __attribute__((constructor))
 * functions. Those blocks are baseline: globals point to them, so they
 * must survive every reset. The harness calls __fuzzbiosis_tracking_start()
 * once, after the global snapshot. The tables are created on first use.
 *
 * Log (fuzzbiosis_log.h): one line per reset that had to free leftover
 * blocks, with their number and total usable size.
 */

#if defined(__linux__)
#define FB_USABLE_SIZE(p) malloc_usable_size(p)
#else
#define FB_USABLE_SIZE(p) ((size_t)0)
#endif

static KEEP uintptr_t *tab = NULL;   /* 0 = empty slot */
static KEEP size_t tab_cap = 0;      /* power of two */
static KEEP unsigned tab_shift = 64; /* 64 - log2(cap) */
static KEEP size_t tab_live = 0;

/* The one tracking switch for all trackers; see above. */
KEEP int __fuzzbiosis_tracking = 0;

void __fuzzbiosis_tracking_start(void)
{
  __fuzzbiosis_tracking = 1;
}

/* Fibonacci hashing: top bits of p * 2^64/phi; pointers are 16-aligned,
   the multiply spreads them over all slots. */
static inline size_t slot_of(uintptr_t p)
{
  return (size_t)((p * 0x9E3779B97F4A7C15ULL) >> tab_shift);
}

static void tab_init(size_t cap)
{
  uintptr_t *t = (uintptr_t *)calloc(cap, sizeof(uintptr_t)); /* libc */
  if (!t)
  {
    perror("fuzzbiosis: heap table");
    abort();
  }
  tab = t;
  tab_cap = cap;
  tab_shift = 64 - (unsigned)__builtin_ctzll(cap);
}

static void tab_insert_raw(uintptr_t p)
{
  size_t mask = tab_cap - 1, i = slot_of(p);
  while (tab[i])
  {
    if (tab[i] == p)
      return;
    i = (i + 1) & mask;
  }
  tab[i] = p;
  tab_live++;
}

static void tab_grow(void)
{
  uintptr_t *old = tab;
  size_t old_cap = tab_cap;
  tab_init(old_cap * 2);
  tab_live = 0;
  for (size_t i = 0; i < old_cap; i++)
    if (old[i])
      tab_insert_raw(old[i]);
  free(old); /* libc */
}

static inline void track_heap(void *p)
{
  if (!__fuzzbiosis_tracking || p == NULL)
    return;
  if (!tab)
    tab_init(1024);
  if ((tab_live + 1) * 2 > tab_cap)
    tab_grow();
  tab_insert_raw((uintptr_t)p);
}

/* Returns 1 if p was tracked (and removes it). */
static inline int untrack_heap(void *p)
{
  if (!tab_live)
    return 0;
  uintptr_t key = (uintptr_t)p;
  size_t mask = tab_cap - 1, i = slot_of(key);
  while (tab[i] != key)
  {
    if (!tab[i])
      return 0;
    i = (i + 1) & mask;
  }
  /* backward-shift deletion: move later entries of the cluster up */
  size_t j = i;
  for (;;)
  {
    j = (j + 1) & mask;
    if (!tab[j])
      break;
    size_t home = slot_of(tab[j]);
    /* can tab[j] move to i?  yes if home is not cyclically in (i, j] */
    if ((j > i && (home <= i || home > j)) ||
        (j < i && (home <= i && home > j)))
    {
      tab[i] = tab[j];
      i = j;
    }
  }
  tab[i] = 0;
  tab_live--;
  return 1;
}

/* ---- replacements the pass redirects to ------------------------------- */

void __fuzzbiosis_track_heap(void *p)
{
  track_heap(p);
}

void *__fuzzbiosis_malloc(size_t n)
{
  void *p = malloc(n);
  track_heap(p);
  return p;
}

void *__fuzzbiosis_calloc(size_t a, size_t b)
{
  void *p = calloc(a, b);
  track_heap(p);
  return p;
}

void *__fuzzbiosis_memalign(size_t al, size_t n)
{
  void *p = memalign(al, n);
  track_heap(p);
  return p;
}

void *__fuzzbiosis_aligned_alloc(size_t al, size_t n)
{
  void *p = aligned_alloc(al, n);
  track_heap(p);
  return p;
}

int __fuzzbiosis_posix_memalign(void **out, size_t al, size_t n)
{
  int rc = posix_memalign(out, al, n);
  if (rc == 0)
    track_heap(*out);
  return rc;
}

void *__fuzzbiosis_valloc(size_t n)
{
  void *p = valloc(n);
  track_heap(p);
  return p;
}

void *__fuzzbiosis_pvalloc(size_t n)
{
  void *p = pvalloc(n);
  track_heap(p);
  return p;
}

char *__fuzzbiosis_strdup(const char *s)
{
  char *p = strdup(s);
  track_heap(p);
  return p;
}

char *__fuzzbiosis_strndup(const char *s, size_t n)
{
  char *p = strndup(s, n);
  track_heap(p);
  return p;
}

/* Allocations made inside libc (e.g. by fopen) are not redirected. Freeing
 * an untracked (baseline) block costs one failed lookup; with nothing
 * tracked it costs nothing. */
void __fuzzbiosis_free(void *p)
{
  if (p == NULL)
    return;
  untrack_heap(p);
  free(p);
}

void *__fuzzbiosis_realloc(void *p, size_t n)
{
  if (p == NULL)
  {
    void *r = realloc(NULL, n);
    track_heap(r);
    return r;
  }
  void *r = realloc(p, n);
  if (r == NULL)
  {
    if (n == 0)
      untrack_heap(p); /* glibc: realloc(p, 0) frees p */
    return NULL;
  }
  if (r != p && untrack_heap(p))
    track_heap(r);
  return r;
}

void *__fuzzbiosis_reallocarray(void *p, size_t a, size_t b)
{
  size_t total;
  if (__builtin_mul_overflow(a, b, &total))
  {
    errno = ENOMEM;
    return NULL;
  }
  return __fuzzbiosis_realloc(p, total);
}

/* getline/getdelim realloc *lineptr inside libc, so the new buffer has to be
 * tracked here after the fact. */
static ssize_t line_common(char **lp, ssize_t r, char *old)
{
  if (lp && *lp != old)
  {
    if (old == NULL)
      track_heap(*lp);
    else if (untrack_heap(old))
      track_heap(*lp);
  }
  return r;
}

ssize_t __fuzzbiosis_getdelim(char **lp, size_t *n, int d, FILE *f)
{
  char *old = lp ? *lp : NULL;
  return line_common(lp, getdelim(lp, n, d, f), old);
}

ssize_t __fuzzbiosis_getline(char **lp, size_t *n, FILE *f)
{
  char *old = lp ? *lp : NULL;
  return line_common(lp, getline(lp, n, f), old);
}

/* ---- control ---------------------------------------------------------- */

int __fuzzbiosis_free_open_heap(void)
{
  int count = (int)tab_live;
  if (!tab_live)
    return 0;
  size_t bytes = 0;
  for (size_t i = 0; i < tab_cap; i++)
    if (tab[i])
    {
      if (__fuzzbiosis_log_on)
        bytes += FB_USABLE_SIZE((void *)tab[i]);
      free((void *)tab[i]); /* libc */
      tab[i] = 0;
    }
  tab_live = 0;
  FB_LOG("reset: freed %d leftover heap block(s), %zu bytes", count, bytes);
  return count;
}