#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/types.h>

#include "fuzzbiosis_mem_track.h"
#include "fuzzbiosis_log.h"

/*
 * Tracks memory mappings created during one persistent iteration and
 * releases the survivors on reset:
 *   MMAP  mmap/mmap64 ... munmap      (released with munmap)
 *   SHM   System V shmat ... shmdt    (released with shmdt)
 * The FuzzbiosisRedirect pass rewrites the target's mmap, mmap64, munmap,
 * shmat and shmdt into the __fuzzbiosis_ functions below. (POSIX shm_open
 * memory is mapped with mmap, so it is covered as MMAP.)
 *
 * Same table design as fuzzbiosis_mem_track.c (open addressing, Fibonacci
 * hashing, backward-shift deletion), keyed by the start address, with the
 * length and the kind of mapping stored alongside.
 *
 * Must NOT be compiled with the FuzzbiosisRedirect pass: mmap/munmap here
 * go straight to libc. State lives in the fuzzbiosis_state section (KEEP),
 * outside the global snapshot.
 *
 * Tracking is on once __fuzzbiosis_tracking is set (fuzzbiosis_mem_track.c);
 * mappings made before that are baseline. The table is created on first
 * use.
 *
 * Log (fuzzbiosis_log.h): one line per reset that had to release leftover
 * mappings, with their number and total length.
 */
#define FB_EXPORT __attribute__((visibility("default")))

typedef enum
{
    MMAP = 0, /* from mmap: released with munmap */
    SHM = 1,  /* from shmat: released with shmdt */
} MemType;

typedef struct
{
    uintptr_t addr; /* start of the mapping, 0 = empty slot */
    size_t len;     /* its length in bytes */
    MemType mem;    /* how to release it */
} mmap_entry;

static KEEP mmap_entry *mmap_tab = NULL;
static KEEP size_t mmap_tab_cap = 0;      /* power of two */
static KEEP unsigned mmap_tab_shift = 64; /* 64 - log2(cap) */
static KEEP size_t mmap_tab_live = 0;

/* Mappings are page-aligned; the multiply spreads them over all slots. */
static inline size_t mmap_slot_of(uintptr_t p)
{
    return (size_t)((p * 0x9E3779B97F4A7C15ULL) >> mmap_tab_shift);
}

static void mmap_tab_init(size_t cap)
{
    mmap_entry *t = (mmap_entry *)calloc(cap, sizeof(mmap_entry)); /* libc */
    if (!t)
    {
        perror("fuzzbiosis: mmap table");
        abort();
    }
    mmap_tab = t;
    mmap_tab_cap = cap;
    mmap_tab_shift = 64 - (unsigned)__builtin_ctzll(cap);
}

static void mmap_tab_insert_raw(uintptr_t addr, size_t len, MemType mem)
{
    size_t mask = mmap_tab_cap - 1, i = mmap_slot_of(addr);
    while (mmap_tab[i].addr)
    {
        if (mmap_tab[i].addr == addr)
        { /* same start again (MAP_FIXED) */
            if (len > mmap_tab[i].len)
                mmap_tab[i].len = len;
            mmap_tab[i].mem = mem;
            return;
        }
        i = (i + 1) & mask;
    }
    mmap_tab[i].addr = addr;
    mmap_tab[i].len = len;
    mmap_tab[i].mem = mem;
    mmap_tab_live++;
}

static void mmap_tab_grow(void)
{
    mmap_entry *old = mmap_tab;
    size_t old_cap = mmap_tab_cap;
    mmap_tab_init(old_cap * 2);
    mmap_tab_live = 0;
    for (size_t i = 0; i < old_cap; i++)
        if (old[i].addr)
            mmap_tab_insert_raw(old[i].addr, old[i].len, old[i].mem);
    free(old); /* libc */
}

static inline void mmap_track(uintptr_t addr, size_t len, MemType mem)
{
    if (!__fuzzbiosis_tracking || !addr)
        return;
    if (!mmap_tab)
        mmap_tab_init(256);
    if ((mmap_tab_live + 1) * 2 > mmap_tab_cap)
        mmap_tab_grow();
    mmap_tab_insert_raw(addr, len, mem);
}

/* Removes the entry of kind mem that starts at addr. Returns 1 and its
   length in *len if there was one; an entry of the other kind is left
   alone (munmap on a shmat address, or shmdt on an mmap address). */
static int mmap_untrack(uintptr_t addr, MemType mem, size_t *len)
{
    if (!mmap_tab_live)
        return 0;
    size_t mask = mmap_tab_cap - 1, i = mmap_slot_of(addr);
    while (mmap_tab[i].addr != addr)
    {
        if (!mmap_tab[i].addr)
            return 0;
        i = (i + 1) & mask;
    }
    if (mmap_tab[i].mem != mem)
        return 0;
    if (len)
        *len = mmap_tab[i].len;
    /* backward-shift deletion: move later entries of the cluster up */
    size_t j = i;
    for (;;)
    {
        j = (j + 1) & mask;
        if (!mmap_tab[j].addr)
            break;
        size_t home = mmap_slot_of(mmap_tab[j].addr);
        /* can mmap_tab[j] move to i?  yes if home is not cyclically in (i, j] */
        if ((j > i && (home <= i || home > j)) ||
            (j < i && (home <= i && home > j)))
        {
            mmap_tab[i] = mmap_tab[j];
            i = j;
        }
    }
    mmap_tab[i].addr = 0;
    mmap_tab[i].len = 0;
    mmap_tab[i].mem = MMAP;
    mmap_tab_live--;
    return 1;
}

/* ---- replacements the pass redirects to ------------------------------- */

FB_EXPORT void *__fuzzbiosis_mmap(void *addr, size_t len, int prot, int flags,
                                  int fd, off_t offset)
{
    void *p = mmap(addr, len, prot, flags, fd, offset);
    if (p != MAP_FAILED)
        mmap_track((uintptr_t)p, len, MMAP); /* failure is not NULL */
    return p;
}

/* A mapping made during this iteration is unmapped normally; unmapping
   only its start keeps the rest tracked. A baseline mapping (made before
   tracking started) is NOT unmapped while tracking is on: a restored
   global may still point into it. Unmapping from the middle of a tracked
   mapping is passed through but not reflected in the table (rare; the
   reset's munmap of the whole range is still correct). */
FB_EXPORT int __fuzzbiosis_munmap(void *addr, size_t len)
{
    uintptr_t a = (uintptr_t)addr;
    size_t tracked_len;
    if (mmap_untrack(a, MMAP, &tracked_len))
    {
        size_t page = 4096, end = (len + page - 1) & ~(page - 1);
        if (end < tracked_len)
            mmap_track(a + end, tracked_len - end, MMAP);
        return munmap(addr, len);
    }
    if (!__fuzzbiosis_tracking)
        return munmap(addr, len);
    return 0; /* baseline mapping: keep it, report success */
}

/* System V shared memory. shmat fails with (void *)-1, not NULL. The
   segment's size comes from IPC_STAT; it is only recorded, shmdt needs
   just the address. Same baseline policy as munmap. */
FB_EXPORT void *__fuzzbiosis_shmat(int shmid, const void *addr, int flags)
{
    void *p = shmat(shmid, addr, flags);
    if (p != (void *)-1)
    {
        struct shmid_ds ds;
        size_t len = shmctl(shmid, IPC_STAT, &ds) == 0 ? ds.shm_segsz : 0;
        mmap_track((uintptr_t)p, len, SHM);
    }
    return p;
}

FB_EXPORT int __fuzzbiosis_shmdt(const void *addr)
{
    if (mmap_untrack((uintptr_t)addr, SHM, NULL))
        return shmdt(addr);
    if (!__fuzzbiosis_tracking)
        return shmdt(addr);
    return 0; /* baseline attachment: keep it, report success */
}

/* ---- control ---------------------------------------------------------- */

FB_EXPORT int __fuzzbiosis_free_open_mmap(void)
{
    int count = (int)mmap_tab_live;
    if (!mmap_tab_live)
        return 0;
    size_t bytes = 0;
    for (size_t i = 0; i < mmap_tab_cap; i++)
        if (mmap_tab[i].addr)
        {
            bytes += mmap_tab[i].len;
            if (mmap_tab[i].mem == SHM)
                shmdt((void *)mmap_tab[i].addr);
            else
                munmap((void *)mmap_tab[i].addr, mmap_tab[i].len);
            mmap_tab[i].addr = 0;
            mmap_tab[i].len = 0;
            mmap_tab[i].mem = MMAP;
        }
    mmap_tab_live = 0;
    FB_LOG("reset: released %d leftover mapping(s), %zu bytes", count, bytes);
    return count;
}