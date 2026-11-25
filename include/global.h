#ifndef FUZZBIOSIS_GLOBAL_H
#define FUZZBIOSIS_GLOBAL_H

/* Global snapshot/restore (fuzzbiosis_global.c). The FuzzbiosisRedirect pass
 * places the target's mutable globals in the __cls_glob section. */

#ifdef __cplusplus
extern "C"
{
#endif

    /* Snapshot __cls_glob. Call once, after the target's one-time setup and
     * before __fuzzbiosis_heap_start(). Returns 0 on success, 1 on error. */
    int __fuzzbiosis_setup_global(void);

    /* Copy the snapshot back. Returns 0 on success, -1 if setup did not
     * succeed. Call between inputs, after files and heap are reclaimed. */
    int __fuzzbiosis_restore_global(void);

#ifdef __cplusplus
}
#endif

#endif