#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "global.h"
#include "fuzzbiosis_log.h"

/*
 * Linux-only global snapshot/restore.
 *
 * The FuzzbiosisRedirect pass places every mutable global of the target in
 * the "__cls_glob" section. Because that name is a valid C identifier,
 * GNU ld defines __start___cls_glob and __stop___cls_glob around it. They
 * are weak so the program still links (and we can report it) when no global
 * ended up in the section.
 *
 * This file is runtime code: it must NOT be built with the redirect pass.
 * So its malloc is libc's own, never tracked by fuzzbiosis_mem_track.c,
 * and its own globals never land in __cls_glob.
 *
 * Log (fuzzbiosis_log.h): the snapshot's size at setup, and setup errors.
 */
#ifdef __cplusplus
extern "C"
{
#endif

  extern char __start___cls_glob[] __attribute__((weak));
  extern char __stop___cls_glob[] __attribute__((weak));

/*
 * The runtime's own state lives in fuzzbiosis_state, like the trackers'
 * (fuzzbiosis_mem_track.h). Without the pass these globals would not be in
 * __cls_glob anyway; the section makes it explicit, and keeps them out of
 * the snapshot even if this file is ever built with the pass by mistake
 * (the pass skips globals that already have a section). Otherwise a restore
 * would roll back `ready` and `snapshot` themselves.
 */
#define GLOBAL_KEEP __attribute__((section("fuzzbiosis_state")))

  static GLOBAL_KEEP char *snapshot = NULL;
  static GLOBAL_KEEP size_t snapshot_size = 0;
  static GLOBAL_KEEP int ready = 0;

  /* Call once, after the target's one-time setup (the harness does this in
   * fuzzbiosis_runtime_init) and before __fuzzbiosis_heap_start(). Returns 0
   * on success, 1 on error. */
  int __fuzzbiosis_setup_global(void)
  {
    if (ready) /* a second call would leak the first snapshot */
      return 0;

    char *start = __start___cls_glob;
    char *stop = __stop___cls_glob;

    if (!start || start == stop)
    {
      FB_LOG("global snapshot failed: __cls_glob is missing or empty");
      fprintf(stderr, "Error: section __cls_glob is missing or empty\n");
      return 1;
    }

    size_t size = (size_t)(stop - start);

    /* Plain malloc is libc's here (no redirect pass on the runtime), so the
     * snapshot is never registered with the heap tracker and survives every
     * reset. */
    char *buf = (char *)malloc(size);
    if (!buf)
    {
      FB_LOG("global snapshot failed: malloc of %zu bytes", size);
      perror("global snapshot malloc");
      return 1;
    }

    memcpy(buf, start, size);
    snapshot = buf;
    snapshot_size = size;
    ready = 1;
    // FB_LOG("global snapshot: %zu bytes", size);
    return 0;
  }

  /* Returns 0 on success, -1 if setup did not succeed. The caller should
   * check this: ignoring -1 means globals silently stop being restored. */
  int __fuzzbiosis_restore_global(void)
  {
    if (!ready)
      return -1;

    /* Globals are in a writable data section, so no mprotect is needed. */
    memcpy(__start___cls_glob, snapshot, snapshot_size);
    return 0;
  }

#ifdef __cplusplus
}
#endif