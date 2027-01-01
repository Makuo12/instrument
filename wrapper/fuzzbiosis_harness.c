#define _GNU_SOURCE
#include <errno.h>
#include <getopt.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "shared.h"
#include "global.h"
#include "fuzzbiosis_mem_track.h"
#include "fuzzbiosis_log.h"
#include "fuzzbiosis_filer.h"

/*
 * In-process harness: the target side of Fuzzbiosis, linked into libtarget.a
 * together with the target and the rest of the runtime (shared.c,
 * fuzzbiosis_global.c, fuzzbiosis_mem_track.c, fuzzbiosis_mem_track.cpp,
 * fuzzbiosis_mmap.c, fuzzbiosis_filer.c). afl-fuzz calls it directly
 * (src/afl-inproc.c):
 *
 *   fuzzbiosis_runtime_init()   once, after afl-fuzz has created the maps:
 *                               trap runtime setup, then the baselines
 *   LLVMFuzzerTestOneInput()    once per input: hand the input over, run
 *                               target_main, then reset its state
 *
 * This replaces the persistent forkserver harness (main + run_persistent):
 * no fork, no SIGSTOP/SIGCONT, no pipes. What stays the same:
 *   - the target's main() (renamed target_main by the redirect pass) gets
 *     the input as a file path, plus FUZZBIOSIS_TARGET_ARGS
 *     (default: "@@ /dev/null");
 *   - the target's exit()/_exit()/_Exit() return to the harness (the
 *     redirect pass sends them to __fuzzbiosis_exit & co below);
 *   - between inputs: fflush, close the input's files, free its heap and
 *     mappings, restore the globals.
 *
 * The reset runs right after target_main returns, also when the target
 * calls exit() or times out (both jump back to exit_env). A crash makes
 * afl-fuzz jump straight out of the target, so that reset never runs; the
 * next input then sees data_reset == 0 and resets first, before it takes
 * its fd snapshot. The flag is set before each reset, so a reset that
 * itself crashes is not retried on every following input.
 *
 * Tracking: the redirect pass only rewrites the target's own calls, so the
 * trackers need no per-tracker setup. One switch, turned on once with
 * __fuzzbiosis_tracking_start() after the global snapshot, keeps out what
 * the target allocated before (static constructors): that is baseline.
 *
 * fd snapshot: taken once, at the first input (see fd_snapshot_due), not
 * for every input. The reset closes every fd that is not in it, so this
 * relies on two things about afl-fuzz after the first input:
 *   - it opens no fd that it keeps across inputs: what it opens later
 *     (queue, crash and hang files, stats, .state markers, auto extras) it
 *     closes again before the next input;
 *   - it has no fd of its own open while the target runs. Syncing breaks
 *     this: sync_fuzzers() and read_foreign_testcases() (-F) run the target
 *     with the sync directories and the imported file still open, and the
 *     reset would close them. Both return at once with AFL_NO_SYNC, so the
 *     one-time snapshot is only the default when AFL_NO_SYNC is set.
 * It is taken at the first input rather than in fuzzbiosis_runtime_init(),
 * because afl-fuzz still opens long-lived files between the two (e.g. the
 * INTROSPECTION log).
 *
 * Environment:
 *   FUZZBIOSIS_TARGET_ARGS   arguments for target_main, "@@" = input path
 *                            (default "@@ /dev/null")
 *   FUZZBIOSIS_FD_SNAPSHOT   "input": fd snapshot before every input;
 *                            "once": only at the first input. Default:
 *                            "once" if AFL_NO_SYNC is set, else "input"
 *                            (see above)
 *   plus the trap runtime's own (LOG_FILE, FOR_DE_INSTRUMENT, META_DATA_FILE,
 *   LOOP_THRESHOLD_FILE, ...), read by shared.c as before.
 *
 * Must NOT be compiled with the FuzzbiosisRedirect pass (it is runtime).
 */

#define FB_EXPORT __attribute__((visibility("default")))

extern int target_main(int argc, char **argv);

/* All harness state lives in fuzzbiosis_state (KEEP): never part of the
   global snapshot, so a restore cannot undo it. */
static KEEP sigjmp_buf exit_env; /* where the target's exit() lands */
static KEEP int input_fd = -1;   /* memfd holding the current input  */
static KEEP char input_path[64];
static KEEP char **target_argv;
static KEEP int target_argc;
static KEEP int data_reset;              /* 1 = the last input's state was reset */
static KEEP int fd_snapshot_every_input; /* FUZZBIOSIS_FD_SNAPSHOT=input  */
static KEEP int fd_snapshot_due = 1;     /* take it before the next input */

/* ------------------------------------------------------------------ */
/* exit() interception (the redirect pass sends the target's calls here) */
/* ------------------------------------------------------------------ */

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

/* Runtime-level fatal errors (including those in shared.c) really end the
   process. In-process that is afl-fuzz itself, so use this only for
   setup errors that make fuzzing impossible. This file is not compiled with
   the redirect pass, so _exit here is the real one. */
void fatal_exit(int code)
{
    _exit(code);
}

/* ------------------------------------------------------------------ */
/* Setup                                                              */
/* ------------------------------------------------------------------ */

/* target_main's arguments: argv[0], then FUZZBIOSIS_TARGET_ARGS split on
   spaces, with every "@@" replaced by the input's path. */
static void build_target_args(void)
{
    const char *spec = getenv("FUZZBIOSIS_TARGET_ARGS");
    if (!spec || !*spec)
        spec = "@@ /dev/null";

    char *copy = strdup(spec); /* never freed: lives for the process */
    int cap = 8;
    char **av = (char **)calloc(cap, sizeof(char *));
    if (!copy || !av)
    {
        log_line("fuzzbiosis: out of memory building target arguments\n");
        fatal_exit(EXIT_FAILURE);
    }

    int ac = 0;
    av[ac++] = "target";
    char *save = NULL;
    for (char *tok = strtok_r(copy, " \t", &save); tok;
         tok = strtok_r(NULL, " \t", &save))
    {
        if (ac + 2 > cap)
        {
            cap *= 2;
            av = (char **)realloc(av, cap * sizeof(char *));
            if (!av)
                fatal_exit(EXIT_FAILURE);
        }
        av[ac++] = strcmp(tok, "@@") ? tok : input_path;
    }
    av[ac] = NULL;

    target_argv = av;
    target_argc = ac;
}

/* Called by afl-fuzz once the coverage maps exist (__AFL_SHM_ID and
   __AFL_TRAP_VIRGIN_SHM_ID are set): the old harness main(), minus the
   forkserver. The order matters as before: the meta/threshold fds and the
   input file must be open before the fd snapshot, so the per-input reset
   never closes them. */
FB_EXPORT void fuzzbiosis_runtime_init(void)
{
    init_log_path();
    setup_env(); /* FOR_DE_INSTRUMENT: id files vs. oracle (address) files */
    setup_fd();

    /* The input is handed to the target as a file. A memfd lives in memory
       (no disk I/O); the target opens it by path through /proc/self/fd, which
       gives it its own offset starting at 0 on every input. */
    input_fd = memfd_create("fuzzbiosis_input", 0);
    if (input_fd < 0)
    {
        log_line("fuzzbiosis: memfd_create failed: %s\n", strerror(errno));
        fatal_exit(EXIT_FAILURE);
    }
    snprintf(input_path, sizeof(input_path), "/proc/self/fd/%d", input_fd);
    build_target_args();

    const char *fs = getenv("FUZZBIOSIS_FD_SNAPSHOT");
    const char *ns = getenv("AFL_NO_SYNC");
    if (fs && !strcmp(fs, "input"))
        fd_snapshot_every_input = 1;
    else if (fs && !strcmp(fs, "once"))
        fd_snapshot_every_input = 0;
    else /* syncing runs the target with afl-fuzz's own fds open */
        fd_snapshot_every_input = !(ns && *ns && strcmp(ns, "0"));
    log_line("fuzzbiosis: fd snapshot %s\n",
             fd_snapshot_every_input
                 ? "before every input"
                 : "once, at the first input");

    collect_traps();
    make_pages_shared();

    resume_traps();
    setup_shm();
    setup_signal(); /* SIGTRAP: the self-disabling probes */


    if (__fuzzbiosis_setup_global())
    {
        log_line("fuzzbiosis: failed to set up the global snapshot\n");
        fatal_exit(EXIT_FAILURE);
    }
    __fuzzbiosis_tracking_start();
}

/* ------------------------------------------------------------------ */
/* Per input                                                          */
/* ------------------------------------------------------------------ */

/* Undo everything the last input left behind: files, then heap, C++ heap
   and mappings, then globals. Streams are closed before the heap is freed,
   because a stream may use a heap buffer the target allocated (setvbuf). */
static void reset_previous_input(void)
{
    fflush(NULL);
    __fuzzbiosis_close_open_file_handles();
    __fuzzbiosis_free_open_heap();
    __fuzzbiosis_free_open_cpp_heap();
    __fuzzbiosis_free_open_mmap();
    if (__fuzzbiosis_restore_global())
    {
        log_line("fuzzbiosis: restoring the globals failed\n");
        fatal_exit(EXIT_FAILURE);
    }
}

FB_EXPORT int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!data_reset)
    {
        data_reset = 1; /* first: a reset that crashes is not retried */
        reset_previous_input();
    }
    data_reset = 0;

    /* Replace the input file's contents. */
    if (ftruncate(input_fd, 0) ||
        pwrite(input_fd, data, size, 0) != (ssize_t)size)
    {
        log_line("fuzzbiosis: writing the input failed: %s\n", strerror(errno));
        fatal_exit(EXIT_FAILURE);
    }

    optind = 0; /* glibc: also reinitializes getopt's internal state */
    // __fuzzbiosis_log_begin_input();

    /* After the reset above, so the snapshot holds only afl-fuzz's and the
       runtime's fds, never one the target left open. */
    if (fd_snapshot_due)
    {
        __fuzzbiosis_snapshot_fds();
        fd_snapshot_due = fd_snapshot_every_input;
    }
    /* savemask = 1 as before: if the target changed its signal mask and then
       called exit(), the jump restores it. */
    if (sigsetjmp(exit_env, 1) == 0)
        target_main(target_argc, target_argv);
    reset_previous_input();
    data_reset = 1;

    return 0;
}