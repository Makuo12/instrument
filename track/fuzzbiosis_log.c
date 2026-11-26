#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "fuzzbiosis_log.h"

/*
 * See fuzzbiosis_log.h. Runtime code: must NOT be built with the redirect
 * pass. State lives in fuzzbiosis_state, so a global restore never undoes
 * it. Lines are written with write() (no stdio, no malloc), so logging
 * still works in a reset after a crash; errno is preserved.
 */
#define LOG_KEEP __attribute__((section("fuzzbiosis_state")))
#define FB_EXPORT __attribute__((visibility("default")))

FB_EXPORT LOG_KEEP int __fuzzbiosis_log_on = 0;
static LOG_KEEP int log_fd = -1;
static LOG_KEEP unsigned long long log_input = 0;

__attribute__((constructor)) FB_EXPORT void __fuzzbiosis_log_init(void);

FB_EXPORT void __fuzzbiosis_log_init(void)
{
    const char *path = getenv("FUZZBIOSIS_RESET_LOG");
    if (log_fd >= 0 || !path || !*path)
        return;
    log_fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (log_fd < 0)
    {
        fprintf(stderr, "fuzzbiosis: cannot open %s: %s\n", path, strerror(errno));
        return;
    }
    __fuzzbiosis_log_on = 1;
}

FB_EXPORT void __fuzzbiosis_log_begin_input(void)
{
    log_input++;
}

FB_EXPORT void __fuzzbiosis_logf(const char *fmt, ...)
{
    if (log_fd < 0)
        return;
    int saved = errno;

    char buf[512];
    int n = snprintf(buf, sizeof(buf), "[fuzzbiosis #%llu] ", log_input);
    va_list ap;
    va_start(ap, fmt);
    int m = vsnprintf(buf + n, sizeof(buf) - (size_t)n - 1, fmt, ap);
    va_end(ap);

    size_t len = (size_t)n + (m > 0 ? (size_t)m : 0);
    if (len > sizeof(buf) - 2)
        len = sizeof(buf) - 2;
    buf[len++] = '\n';
    ssize_t w = write(log_fd, buf, len);
    (void)w;
    errno = saved;
}