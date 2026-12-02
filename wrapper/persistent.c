#define _GNU_SOURCE
#include <getopt.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/ucontext.h>
#include <sys/wait.h>

#include "shared.h"

#define uthash_malloc(sz) __real_malloc(sz)
#define uthash_free(ptr, sz) __real_free(ptr)

#include "uthash.h"
#include "global.h"

#define KEEP __attribute__((section("untracer_state")))

/* afl-fuzz scans the target binary for this string (check_binary) and only
   then runs in persistent mode, i.e. accepts a child that stops itself
   (SIGSTOP) after each input instead of exiting. __AFL_LOOP embeds the same
   marker in AFL++-instrumented targets. "used" keeps the optimizer from
   deleting the otherwise unreferenced variable. */
static volatile const char *persist_sig __attribute__((used)) = PERSIST_SIG;

/* exit() interception                                                */
/* ------------------------------------------------------------------ */

sigjmp_buf env;

extern int target_main(int argc, char **argv);
// extern void __reset_loop_counters(void);
extern void __real__exit(int) __attribute__((noreturn));

/* The target's exit()/_exit()/_Exit() return to the persistent loop. */
__attribute__((noreturn)) void __wrap_exit(int value)
{
    siglongjmp(env, value ? value : 1);
}
__attribute__((noreturn)) void __wrap__exit(int value)
{
    siglongjmp(env, value ? value : 1);
}
__attribute__((noreturn)) void __wrap__Exit(int value)
{
    siglongjmp(env, value ? value : 1);
}

/* Harness-level fatal errors (including those in shared.c) must really
   terminate, not longjmp, so bypass the wrapper. */
void fatal_exit(int code)
{
    __real__exit(code);
}

/* ------------------------------------------------------------------ */
/* Persistent fork server                                             */
/* ------------------------------------------------------------------ */

static void run_persistent(char *argv0, char *input)
{
    uint32_t msg = 1;
    int standalone = !getenv(SHM_ENV_VAR) || write(FORKSRV_FD + 1, &msg, 4) != 4;

    char devnull[] = "/dev/null";
    char *args[] = {argv0, input, devnull, NULL};

    int child = -1; /* no persistent child yet */

    /* Inputs per child before it exits and a fresh one is forked (like the N
       in __AFL_LOOP(N)). 0 = unlimited: the closure reset (files, heap,
       globals) is what keeps iterations independent. */
    uint32_t persist_cnt = 0;
    const char *pc = getenv("TRAP_PERSIST_CNT");
    if (pc && atoi(pc) > 0)
        persist_cnt = (uint32_t)atoi(pc);

    if (standalone)
    {
        /* No forkserver protocol: just run the target once and exit. */
        child = fork();
        if (child == 0)
        {
            // __reset_loop_counters();
            /* volatile: must survive the siglongjmp from __wrap_exit */
            volatile int rc = 0;
            int jumped = sigsetjmp(env, 1);
            if (jumped == 0)
                rc = target_main(3, args);
            else
                rc = jumped; /* target called exit(rc) */
            fflush(NULL);
            __real__exit(rc);
        }
        int wait_status = 0;
        while (waitpid(child, &wait_status, 0) < 0)
        {
            if (errno != EINTR)
            {
                log_line("waitpid: %s\n", strerror(errno));
                __real__exit(1);
            }
        }
        if (WIFSIGNALED(wait_status))
            log_line("child killed by signal %d\n", WTERMSIG(wait_status));
        log_line("new edges=%u new loop buckets=%u\n", trace_bits[0],
                 trace_bits[3]);
        __real__exit(WIFEXITED(wait_status) ? WEXITSTATUS(wait_status)
                                            : 128 + WTERMSIG(wait_status));
    }

    /* Forkserver loop: the PARENT talks to afl-fuzz. The child is the
       persistent process that loops internally and stops itself. */
    for (;;)
    {
        uint32_t cmd;
        if (read(FORKSRV_FD, &cmd, 4) != 4)
            __real__exit(0); /* afl went away */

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
                /* If the forkserver dies (afl-fuzz stops it to rebuild the
                   target after de-instrumentation), take this child down too,
                   even while it is stopped between inputs. If the parent died
                   before this line, exit now. */
                pid_t fsrv_pid = getppid();
                prctl(PR_SET_PDEATHSIG, SIGKILL);
                if (getppid() != fsrv_pid)
                    __real__exit(0);

                /* Persistent child: close afl's pipes, it doesn't need them. */
                close(FORKSRV_FD);
                close(FORKSRV_FD + 1);

                /* volatile: modified after sigsetjmp and read after a
                   siglongjmp, so it must not live in a register */
                volatile uint32_t iter = 0;
                for (;;)
                {
                    int sig = sigsetjmp(env, 1);
                    if (sig == 0)
                    {
                        optind = 0; /* glibc: also reinitializes getopt's internal state */
                        // __reset_loop_counters();
                        int rc = target_main(3, args);
                        (void)rc;
                    }
                    fflush(NULL);
                    close_open_file_handles();
                    free_open_heap();
                    if (__untracer_restore_global())
                    {
                        log_line("__untracer_restore_global failed to clean\n");
                        __real__exit(EXIT_FAILURE);
                    }
                    /* Iteration cap reached: exit normally; the forkserver
                       reports the exit as this input's result and forks a
                       fresh child for the next one. */
                    if (persist_cnt && ++iter >= persist_cnt)
                        __real__exit(0);
                    /* Stop myself; parent resumes me with SIGCONT for the
                       next test case, or kills+replaces me on timeout. */
                    raise(SIGSTOP);
                }
            }
            else if (child < 0) {
                log_line("could not fork child\n");
                __real__exit(1);
            }
        }
        else
        {
            /* Reuse the existing stopped child. */
            kill(child, SIGCONT);
        }

        /* Tell afl-fuzz the PID to watch/kill on timeout. */
        if (write(FORKSRV_FD + 1, &child, 4) != 4)
            __real__exit(0);

        /* Wait for the child to stop (iteration done) or die (crash/killed). */
        int wait_status = 0;
        while (waitpid(child, &wait_status, WUNTRACED) < 0)
        {
            if (errno != EINTR)
            {
                log_line("waitpid: %s\n", strerror(errno));
                __real__exit(1);
            }
        }

        if (write(FORKSRV_FD + 1, &wait_status, 4) != 4)
            __real__exit(0);

        /* Child exited or was killed (crash, timeout, loop-count exit):
           force a fresh fork next iteration. A stopped child is reused. */
        if (!WIFSTOPPED(wait_status))
            child = -1;
    }
}

int main(int argc, char **argv)
{
    init_log_path();
    setup_env(); /* FOR_DE_INSTRUMENT: id files vs. oracle (address) files */
    setup_fd();  /* after setup_env(), and before __untracer_snapshot_fds():
                    these fds must survive the per-iteration fd reset */
    if (argc < 2)
    {
        log_line("usage: harness <input_file>\n");
        __real__exit(EXIT_FAILURE);
    }
    collect_traps();
    make_pages_shared();

    setup_shm();
    setup_signal();

    if (__untracer_setup_global())
    {
        log_line("failed to setup globals \n");
        __real__exit(EXIT_FAILURE);
    }

    __untracer_snapshot_fds();
    __untracer_heap_start();

    run_persistent(argv[0], argv[1]);
    return 0;
}