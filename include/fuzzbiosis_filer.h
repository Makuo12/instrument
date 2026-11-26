#ifndef FUZZBIOSIS_FILER_H
#define FUZZBIOSIS_FILER_H

#ifdef __cplusplus
extern "C"
{
#endif

    /* Record the open file descriptors as the baseline for the next reset.
     * Call once per input, right before target_main: every fd open at that
     * point (the harness's, afl-fuzz's, the input memfd) is kept; anything
     * else still open at the reset is closed. */
    void __fuzzbiosis_snapshot_fds(void);

    /* Add one descriptor to the current baseline, so the next reset does not
     * close it. Only needed for an fd opened after the snapshot that must
     * outlive the input; the next snapshot picks it up by itself. */
    void __fuzzbiosis_keep_fd(int fd);

    /* Close every stream the target opened during the input, then every
     * descriptor that is not in the baseline. Call before
     * __fuzzbiosis_free_open_heap() and the global restore. */
    void __fuzzbiosis_close_open_file_handles(void);

#ifdef __cplusplus
}
#endif

#endif /* FUZZBIOSIS_FILER_H */