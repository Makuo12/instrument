#define _GNU_SOURCE
#include <signal.h>
#include <string.h>

/*
 * Keeps the target from replacing the signal handlers Fuzzbiosis needs.
 *
 * In-process (variants 8-9) the target shares its handlers with afl-fuzz.
 * ffmpeg, for example, installs its own SIGINT and SIGTERM handlers: afl-fuzz
 * then never sees the SIGINT that ends a campaign and keeps running until it
 * is killed, without final stats.
 *
 * The FuzzbiosisRedirect pass sends the target's sigaction(), signal() and
 * signal()'s glibc variants to the functions below:
 *   protected signal   not applied, but reported as a success: an error could
 *                      make the target print a message and give up. The
 *                      previous handler is reported as SIG_DFL, so the target
 *                      never gets a pointer to ours.
 *   any other signal   passed on to the real function.
 *
 * A target that handles its own SIGSEGV, SIGABRT, ... is therefore reported
 * as crashing in variants 7-9; the fork-server variants (1-6) are not
 * redirected and still run its handler.
 *
 * Must NOT be compiled with the FuzzbiosisRedirect pass: sigaction/signal
 * here are the real ones.
 */
#define FB_EXPORT __attribute__((visibility("default")))

typedef void (*fb_handler)(int);

/* Keep in step with the handlers installed in wrapper/fuzzbiosis_shared.c,
   AFL++'s src/afl-inproc.c and setup_signal_handlers() (afl-fuzz-init.c). */
static int is_protected(int sig)
{
    switch (sig)
    {
    /* trap runtime: the self-disabling probes */
    case SIGTRAP:
    /* afl-inproc.c: timeout and crashes */
    case SIGALRM:
    case SIGSEGV:
    case SIGBUS:
    case SIGILL:
    case SIGFPE:
    case SIGABRT:
    /* afl-fuzz: stop */
    case SIGHUP:
    case SIGINT:
    case SIGTERM:
    /* afl-fuzz: window resize, skip entry, sync, ignored */
    case SIGWINCH:
    case SIGUSR1:
    case SIGUSR2:
    case SIGTSTP:
    case SIGPIPE:
    /* afl-fuzz has no handler, but waits for the de-instrumentation rebuild:
       a target handler calling wait() (tcpdump) could take its exit status */
    case SIGCHLD:
        return 1;
    default:
        return 0;
    }
}

FB_EXPORT int __fuzzbiosis_sigaction(int sig, const struct sigaction *act,
                                     struct sigaction *old)
{
    if (is_protected(sig))
    {
        if (old)
        {
            memset(old, 0, sizeof(*old));
            old->sa_handler = SIG_DFL;
        }
        return 0;
    }
    return sigaction(sig, act, old);
}

/* signal(), bsd_signal(), ssignal() */
FB_EXPORT fb_handler __fuzzbiosis_signal(int sig, fb_handler handler)
{
    if (is_protected(sig))
        return SIG_DFL;
    return signal(sig, handler);
}

/* System V version: the handler is reset to SIG_DFL when it runs. glibc's
   <signal.h> turns signal() into __sysv_signal() for code built with
   -std=c11 and _XOPEN_SOURCE, such as ffmpeg. */
FB_EXPORT fb_handler __fuzzbiosis_sysv_signal(int sig, fb_handler handler)
{
    if (is_protected(sig))
        return SIG_DFL;
#ifdef __GLIBC__
    return __sysv_signal(sig, handler);
#else
    return signal(sig, handler);
#endif
}
