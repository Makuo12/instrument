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

#if defined(__linux__)
#define UC_PC(uc) ((uc)->uc_mcontext.gregs[REG_RIP])
#elif defined(__APPLE__) && defined(__x86_64__)
#define UC_PC(uc) ((uc)->uc_mcontext->__ss.__rip)
#elif defined(__APPLE__) && defined(__aarch64__)
#define UC_PC(uc) ((uc)->uc_mcontext->__ss.__pc)
#else
#error "unsupported platform"
#endif

/* ------------------------------------------------------------------ */
/* exit() interception                                                */
/* ------------------------------------------------------------------ */

sigjmp_buf env;

extern int target_main(int argc, char **argv);
extern void __reset_loop_counters(void);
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
/* SIGTRAP handler                                                    */
/* ------------------------------------------------------------------ */

void trap_handler(int sig, siginfo_t *info, void *ctx)
{
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)ctx;
    uintptr_t rip = (uintptr_t)UC_PC(uc);
    uintptr_t addr = rip - 1;

    if (addr < 0x400000)
    {
        sig_log("addr underflow, base address assumption wrong: ", addr);
        abort();
    }
    uintptr_t resume_addr = 0;
    unsigned char *trap = (unsigned char *)addr;
    int32_t value = 0, new_value = 0, index_block = 0;
    int32_t bucket_value = 0;
    // Loop-counter layout:  0xcc 0x90 0x90 0x90 0x90 id0 id1 id2 id3   (9 bytes)
    // Edge-counter layout:  0xcc id0 id1 id2 id3                       (5 bytes)
    if (*trap == 0xcc && trap[1] == 0x90 && trap[2] == 0x90 && trap[3] == 0x90 &&
        trap[4] == 0x90)
    {
        uintptr_t cmp_addr = addr - 7;
        uintptr_t num_addr = cmp_addr + 1;
        memcpy(&value, (void *)num_addr, sizeof(value));
        if (value <= 1)
            new_value = 2;
        else if (value < LOOP_START_ADD)
            new_value = value + BUCKET_SMALL_INC;
        else
            new_value = value + ADD_INC;

        memcpy(&index_block, (void *)(addr + 5), sizeof(index_block));
        if (new_value >= MAX_LOOP)
        {
            unsigned char *cmp = (unsigned char *)(addr - 7);

            int layout_ok = cmp[0] == 0x3d &&                                      // cmp eax, imm32
                             cmp[5] == 0x7e &&                                      // jle rel8
                             cmp[16] == 0x83 && cmp[17] == 0xc0 && cmp[18] == 0x01; // addl $1,%eax

            if (layout_ok)
            {
                memset(cmp, 0x90, 19);   // cmp(5) + jle(2) + trap/nops/id(9) + addl(3)
                resume_addr = addr + 12; // the store
            }
            else
            {
                sig_log("unexpected layout, nopping trap only, addr=", addr);
                memset(trap, 0x90, 9);  // old behavior
                resume_addr = addr + 9; // the addl at 1:
            }

            meta_data_dump(index_block, (uintptr_t)trap);
        }
        else
        {
            memcpy((void *)num_addr, &new_value, sizeof(new_value));
            resume_addr = cmp_addr;
            loop_threshold_write(index_block, new_value, (uintptr_t)trap);
        }

        if (new_value <= LOOP_START_ADD)
            bucket_value = new_value / 2;
        else
            bucket_value = 5 + ((new_value / 10) - 1);

        record_hit(index_block, (uint32_t)bucket_value + 1, 1);
    }
    else if (*trap == 0xcc)
    {
        memcpy(&index_block, (void *)(addr + 1), sizeof(index_block));
        memset(trap, 0x90, 5);
        resume_addr = addr + 5;
        record_hit(index_block, 1, 0);
        meta_data_dump(index_block, (uintptr_t)trap);
    }
    else
    {
        sig_log("failed at addr=", addr);
        sig_log("            offset=", addr - 0x400000);
        abort();
    }

    UC_PC(uc) = resume_addr;
}

void crash_handler(int sig, siginfo_t *info, void *context)
{
    (void)info;
    (void)context;
    siglongjmp(env, sig);
}

static void setup_signal(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);

    // SIGTRAP handler
    sa.sa_sigaction = trap_handler;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigaction(SIGTRAP, &sa, NULL);

    // // Crash handler
    // sa.sa_sigaction = crash_handler;
    // sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    // sigaction(SIGILL, &sa, NULL);
    // sigaction(SIGABRT, &sa, NULL);
    // sigaction(SIGSEGV, &sa, NULL);
    // sigaction(SIGBUS, &sa, NULL);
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
                        __reset_loop_counters();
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