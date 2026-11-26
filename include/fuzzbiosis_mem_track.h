#ifndef FUZZBIOSIS_MEM_TRACK_H
#define FUZZBIOSIS_MEM_TRACK_H

/* Runtime state lives in its own section, outside the __cls_glob snapshot,
   so a global restore never rolls it back. */
#ifndef KEEP
#define KEEP __attribute__((section("fuzzbiosis_state")))
#endif

#ifdef __cplusplus
extern "C"
{
#endif

    /* ---- tracking switch (fuzzbiosis_mem_track.c) ---------------------- */

    /* One switch for all trackers: heap, C++ heap, mappings and streams.
     * Off until __fuzzbiosis_tracking_start(); what the target allocates or
     * opens before that (its static constructors) is baseline and is never
     * freed or closed by a reset. */
    extern int __fuzzbiosis_tracking;

    /* Call once in fuzzbiosis_runtime_init, after the global snapshot. */
    void __fuzzbiosis_tracking_start(void);

    /* ---- C heap (fuzzbiosis_mem_track.c) -------------------------------- */

    /* Free every tracked block that is still live. Call after closing the
     * tracked file handles and before restoring globals. Returns the number
     * of blocks freed. */
    int __fuzzbiosis_free_open_heap(void);
    void __fuzzbiosis_track_heap(void *p);
    void __fuzzbiosis_free(void *p);

    /* ---- C++ heap (fuzzbiosis_mem_track.cpp) ---------------------------- */

    /* Release every tracked operator new / new[] block that is still live,
     * with the matching operator delete / delete[]. Destructors do not run.
     * Returns the number of blocks freed. */
    int __fuzzbiosis_free_open_cpp_heap(void);

    /* ---- mappings (fuzzbiosis_mmap.c) ----------------------------------- */

    /* Release every tracked mmap mapping (munmap) and System V attachment
     * (shmdt) that is still live. Returns the number released. */
    int __fuzzbiosis_free_open_mmap(void);

#ifdef __cplusplus
}
#endif

#endif /* FUZZBIOSIS_MEM_TRACK_H */