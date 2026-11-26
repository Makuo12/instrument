#ifndef FUZZBIOSIS_FILER_H
#define FUZZBIOSIS_FILER_H

#ifdef __cplusplus
extern "C" {
#endif

/* Record the open file descriptors, and the streams opened so far, as the
 * baseline. Call once, after the target's one-time setup and the global
 * snapshot, and before __fuzzbiosis_heap_start(). Baseline descriptors and
 * streams are never closed by the reset. */
void __fuzzbiosis_snapshot_fds(void);

/* Add one descriptor to the baseline. The fuzzer must call this for every
 * descriptor IT opens after the snapshot (log files, crash outputs, pipes to
 * a compiler, ...); otherwise the next reset closes it, because the fuzzer
 * and the target share one process. */
void __fuzzbiosis_keep_fd(int fd);

/* Close every stream the target opened during the current iteration, then
 * every descriptor that is not in the baseline. Call before
 * __fuzzbiosis_free_open_heap() and the global restore. */
void __fuzzbiosis_close_open_file_handles(void);
void __fuzzbiosis_file_start(void);

#ifdef __cplusplus
}
#endif

#endif
