#ifndef FUZZBIOSIS_MEM_TRACK_H
#define FUZZBIOSIS_MEM_TRACK_H

#ifdef __cplusplus
extern "C" {
#endif

/* Start tracking. Call once, after the target's one-time setup (and after
 * the global snapshot and fd snapshot). Everything allocated before this
 * point is baseline and is never freed by the reset. */
void __fuzzbiosis_heap_start(void);

/* Free every block allocated during the current iteration that is still
 * live. Call after closing tracked file handles and before restoring
 * globals. Returns the number of blocks freed. */
int __fuzzbiosis_free_open_heap(void);

#ifdef __cplusplus
}
#endif

#endif
