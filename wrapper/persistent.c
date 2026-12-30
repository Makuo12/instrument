#define _GNU_SOURCE
#include <errno.h>
#include <getopt.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/ucontext.h>
#include <sys/wait.h>
#include <unistd.h>

#include "shared.h"
#include "target_args.h"
#include "global.h"
#include "fuzzbiosis_mem_track.h"
#include "fuzzbiosis_log.h"
#include "fuzzbiosis_filer.h"

/*
 * Persistent fork-server harness (ipc_persisent.elf): afl-fuzz talks to it
 * over the fork-server pipes; one forked child runs many inputs, and the
 * closure runtime (track.o) resets its state between them.
 *
 * Same target IR and same reset as the in-process harness
 * (fuzzbiosis_harness.c): the target is built with the FuzzbiosisRedirect
 * pass, which
 *   - sends the target's malloc/new/mmap/fopen/... to the __fuzzbiosis_
 *     trackers in track.o, and
 *   - sends the target's exit()/_exit()/_Exit() to __fuzzbiosis_exit & co
 *     below, which jump back to the loop.
 * No -Wl,--wrap flags. This file is harness code: it must NOT be built with
 * the pass, so exit/_exit/malloc here are the real libc ones.
 */

#define FB_EXPORT __attribute__((visibility("default")))

/* afl-fuzz scans the target binary for this string (check_binary) and only
   then runs in persistent mode, i.e. accepts a child that stops itself
   (SIGSTOP) after each input instead of exiting. __AFL_LOOP embeds the same
   marker in AFL++-instrumented targets. "used" keeps the optimizer from
   deleting the otherwise unreferenced variable. */
static volatile const char *persist_sig __attribute__((used)) = PERSIST_SIG;

extern int target_main(int argc, char **argv);

/* ------------------------------------------------------------------ */
/* exit() interception (the redirect pass sends the target's calls here) */
/* ------------------------------------------------------------------ */

static sigjmp_buf exit_env;

__attribute__((noreturn)) FB_EXPORT void __fuzzbiosis_exit(int value)
{
    siglongjmp(exit_env, value ? value : 1);
}
__attribute__((noreturn)) FB_EXPORT void __fuzzbiosis__exit(int value)
{
    siglongjmp(exit_env, value ? value : 1);
}
__attribute__((noreturn)) FB_EXPORT void __fuzzbiosis__Exit(int value)
{
    siglongjmp(exit_env, value ? value : 1);
}

/* Harness-level fatal errors (including those in shared.c) really end the
   process. This file is not built with the pass, so _exit is the real one. */
void fatal_exit(int code)
{
    _exit(code);
}

/* ------------------------------------------------------------------ */
/* Per-input reset (same order as fuzzbiosis_harness.c)               */
/* ------------------------------------------------------------------ */

/* Files, then heap, C++ heap and mappings, then globals. Streams are closed
   before the heap is freed, because a stream may use a heap buffer the
   target allocated (setvbuf). */
static void reset_after_input(void)
{
    fflush(NULL);
    __fuzzbiosis_close_open_file_handles();
    __fuzzbiosis_free_open_heap();
    __fuzzbiosis_free_open_cpp_heap();
    __fuzzbiosis_free_open_mmap();
    if (__fuzzbiosis_restore_global())
    {
        log_line("fuzzbiosis: restoring the globals failed\n");
        _exit(EXIT_FAILURE);
    }
}

/* Runs one input. Returns the target's exit status (exit(n) included). */
static int run_one(int target_argc, char **args)
{
    /* volatile: modified after sigsetjmp and read after a siglongjmp */
    volatile int rc = 0;
    optind = 0; /* glibc: also reinitializes getopt's internal state */
    __fuzzbiosis_log_begin_input();
    int jumped = sigsetjmp(exit_env, 1);
    if (jumped == 0)
        rc = target_main(target_argc, args);
    else
        rc = jumped; /* target called exit(rc) */
    return rc;
}

/* ------------------------------------------------------------------ */
/* Persistent fork server                                             */
/* ------------------------------------------------------------------ */

static void run_persistent(char *argv0, char *input)
{
    uint32_t msg = 1;
    int standalone = !getenv(SHM_ENV_VAR) || write(FORKSRV_FD + 1, &msg, 4) != 4;

    int target_argc;
    char **args = build_target_args(argv0, input, &target_argc);

    pid_t child = -1; /* no persistent child yet */

    /* Inputs per child before it exits and a fresh one is forked (like the N
       in __AFL_LOOP(N)). 0 = unlimited: the closure reset (files, heap,
       mappings, globals) is what keeps iterations independent. */
    uint32_t persist_cnt = 0;
    const char *pc = getenv("TRAP_PERSIST_CNT");
    if (pc && atoi(pc) > 0)
        persist_cnt = (uint32_t)atoi(pc);

    if (standalone)
    {
        /* No fork-server protocol: run the target once and exit. */
        child = fork();
        if (child == 0)
        {
            __fuzzbiosis_snapshot_fds();
            int rc = run_one(target_argc, args);
            fflush(NULL);
            _exit(rc);
        }
        int wait_status = 0;
        while (waitpid(child, &wait_status, 0) < 0)
        {
            if (errno != EINTR)
            {
                log_line("waitpid: %s\n", strerror(errno));
                _exit(1);
            }
        }
        if (WIFSIGNALED(wait_status))
            log_line("child killed by signal %d\n", WTERMSIG(wait_status));
        log_line("new edges=%u new loop buckets=%u\n", trace_bits[0],
                 trace_bits[3]);
        _exit(WIFEXITED(wait_status) ? WEXITSTATUS(wait_status)
                                     : 128 + WTERMSIG(wait_status));
    }

    /* Fork-server loop: the PARENT talks to afl-fuzz. The child is the
       persistent process that loops internally and stops itself. */
    for (;;)
    {
        uint32_t cmd;
        if (read(FORKSRV_FD, &cmd, 4) != 4)
            _exit(0); /* afl went away */

        uint32_t prev_timed_out = cmd; /* afl tells us if the last run timed out */

        if (child == -1 || prev_timed_out)
        {
            /* No usable child: spawn a fresh persistent process. */
            if (child != -1)
            {
                kill(child, SIGKILL);
                waitpid(child, NULL, 0);
            }
            child = fork();
            if (child == 0)
            {
                /* If the fork server dies (afl-fuzz stops it to rebuild the
                    target after de-instrumentation), take this child down too,
                    even while it is stopped between inputs. If the parent died
                   before this line, exit now. */
                pid_t fsrv_pid = getppid();
                prctl(PR_SET_PDEATHSIG, SIGKILL);
                if (getppid() != fsrv_pid)
                    _exit(0);

                /* The child does not need afl's pipes. Snapshot the fds only
                    after closing them, so the per-input reset never closes
                    fds the target opened that happen to reuse those numbers,
                   while the meta/threshold fds from setup_fd() stay open. */
                close(FORKSRV_FD);
                close(FORKSRV_FD + 1);
                __fuzzbiosis_snapshot_fds();

                volatile uint32_t iter = 0;
                for (;;)
                {
                    (void)run_one(target_argc, args);
                    reset_after_input();
                    /* Iteration cap reached: exit normally; the fork server
                       reports the exit as this input's result and forks a
                       fresh child for the next one. */
                    if (persist_cnt && ++iter >= persist_cnt)
                        _exit(0);
                    /* Stop myself; the parent resumes me with SIGCONT for the
                       next input, or kills and replaces me on timeout. */
                    raise(SIGSTOP);
                }
            }
            else if (child < 0)
            {
                log_line("could not fork child\n");
                _exit(1);
            }
        }
        else
        {
            /* Reuse the stopped child. */
            kill(child, SIGCONT);
        }

        /* Tell afl-fuzz the PID to watch/kill on timeout. */
        if (write(FORKSRV_FD + 1, &child, 4) != 4)
            _exit(0);

        /* Wait for the child to stop (input done) or die (crash/killed). */
        int wait_status = 0;
        while (waitpid(child, &wait_status, WUNTRACED) < 0)
        {
            if (errno != EINTR)
            {
                log_line("waitpid: %s\n", strerror(errno));
                _exit(1);
            }
        }

        if (write(FORKSRV_FD + 1, &wait_status, 4) != 4)
            _exit(0);

        /* Child exited or was killed (crash, timeout, iteration cap): fork a
           fresh one next time. A stopped child is reused. */
        if (!WIFSTOPPED(wait_status))
            child = -1;
    }
}

int main(int argc, char **argv)
{
    init_log_path();
    setup_env(); /* FOR_DE_INSTRUMENT: id files vs. oracle (address) files */
    setup_fd();  /* before the fd snapshot: these fds survive every reset */
    if (argc < 2)
    {
        log_line("usage: harness <input_file>\n");
        _exit(EXIT_FAILURE);
    }
    collect_traps();
    make_pages_shared(); /* MAP_SHARED: patches survive re-forking */

    setup_shm();
    setup_signal();

    /* Baseline = the state after the target's static constructors. Taken in
       the fork server, so every child starts from it. */
    if (__fuzzbiosis_setup_global())
    {
        log_line("fuzzbiosis: failed to set up the global snapshot\n");
        _exit(EXIT_FAILURE);
    }
    __fuzzbiosis_tracking_start();

    run_persistent(argv[0], argv[1]);
    return 0;
}