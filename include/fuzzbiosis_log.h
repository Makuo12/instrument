#ifndef FUZZBIOSIS_LOG_H
#define FUZZBIOSIS_LOG_H

/*
 * Tracking log for the Fuzzbiosis reset runtime: shows what each reset had
 * to clean up (leftover streams, fds, heap blocks, mappings), so you can see
 * how well the tracking works.
 *
 * Off unless FUZZBIOSIS_RESET_LOG names a file (opened for append). Each
 * line starts with [fuzzbiosis #N], N being the input that left the state
 * behind (0 = setup). An input that left nothing behind writes nothing.
 */

#ifdef __cplusplus
extern "C"
{
#endif

    extern int __fuzzbiosis_log_on;

    /* Opens the log. Runs by itself at process start (constructor), before
     * the first fd snapshot; calling it again does nothing. */
    void __fuzzbiosis_log_init(void);

    /* Call once per input, before the fd snapshot: numbers the lines. */
    void __fuzzbiosis_log_begin_input(void);

    void __fuzzbiosis_logf(const char *fmt, ...)
        __attribute__((format(printf, 1, 2)));

#ifdef __cplusplus
}
#endif

#define FB_LOG(...)                         \
    do                                      \
    {                                       \
        if (__fuzzbiosis_log_on)            \
            __fuzzbiosis_logf(__VA_ARGS__); \
    } while (0)

#endif /* FUZZBIOSIS_LOG_H */