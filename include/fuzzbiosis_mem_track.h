#ifndef FUZZBIOSIS_MEM_TRACK_H
#define FUZZBIOSIS_MEM_TRACK_H
#define KEEP __attribute__((section("fuzzbiosis_state")))
#ifdef __cplusplus
extern "C"
{
#endif

    /* Start tracking. Call once, after the target's one-time setup (and after
     * the global snapshot and fd snapshot). Everything allocated before this
     * point is baseline and is never freed by the reset. */
    void __fuzzbiosis_heap_start(void);

    /* Free every block allocated during the current iteration that is still
     * live. Call after closing tracked file handles and before restoring
     * globals. Returns the number of blocks freed. */
    int __fuzzbiosis_free_open_heap(void);
    void __fuzzbiosis_track_heap(void *p);
    void __fuzzbiosis_free(void *p);

    /* Mappings (fuzzbiosis_mmap_track.c): mmap and System V shmat. Start
     * tracking after the target's setup, like __fuzzbiosis_heap_start; on reset
     * release the iteration's leftovers (munmap or shmdt). Returns the number
     * of mappings released. */
    void __fuzzbiosis_mmap_start(void);
    int __fuzzbiosis_free_open_mmap(void);

#ifdef __cplusplus
}
#endif

#endif