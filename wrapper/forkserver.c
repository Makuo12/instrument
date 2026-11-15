#define _GNU_SOURCE
#include <signal.h>
#include <sys/ucontext.h>
#include <sys/wait.h>

#include "shared.h"

#if defined(__linux__)
#define UC_PC(uc) ((uc)->uc_mcontext.gregs[REG_RIP])
#elif defined(__APPLE__) && defined(__x86_64__)
#define UC_PC(uc) ((uc)->uc_mcontext->__ss.__rip)
#elif defined(__APPLE__) && defined(__aarch64__)
#define UC_PC(uc) ((uc)->uc_mcontext->__ss.__pc)
#else
#error "unsupported platform"
#endif

extern int target_main(int argc, char **argv);
extern void __reset_loop_counters(void);

/* exit() is not wrapped in the fork-server build, so a normal exit is fine. */
void fatal_exit(int code)
{
    exit(code);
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
            new_value = 4;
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
            bucket_value = new_value / 4;
        else
            bucket_value = 5 + ((new_value / 20) - 1);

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

static void setup_signal(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_sigaction = trap_handler;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigaction(SIGTRAP, &sa, NULL);
}

/* ------------------------------------------------------------------ */
/* Fork server                                                        */
/* ------------------------------------------------------------------ */

static void run_forkserver(char *argv0, char *input)
{
    uint32_t msg = 1;
    int standalone = !getenv(SHM_ENV_VAR) || write(FORKSRV_FD + 1, &msg, 4) != 4;

    char devnull[] = "/dev/null";
    char *args[] = {argv0, input, devnull, NULL};

    for (;;)
    {
        if (!standalone)
        {
            uint32_t cmd;
            if (read(FORKSRV_FD, &cmd, 4) != 4)
                _exit(0); /* afl went away */
        }

        pid_t child = fork();
        if (child == 0)
        {
            close(FORKSRV_FD); /* don't hold afl's pipes open */
            close(FORKSRV_FD + 1);
            // __reset_loop_counters();
            int rc = target_main(3, args);
            fflush(NULL);
            _exit(rc);
        }
        else if (child < 0)
        {
            log_line("could not fork child\n");
            _exit(1);
        }

        /* tell AFL the child's PID so it can kill it on timeout */
        if (!standalone)
        {
            if (write(FORKSRV_FD + 1, &child, 4) != 4)
                _exit(0);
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

        if (standalone)
        {
            if (WIFSIGNALED(wait_status))
                log_line("child killed by signal %d\n", WTERMSIG(wait_status));
            log_line("new edges=%u new loop buckets=%u\n", trace_bits[0],
                     trace_bits[3]);
            exit(WIFEXITED(wait_status) ? WEXITSTATUS(wait_status)
                                        : 128 + WTERMSIG(wait_status));
        }

        if (write(FORKSRV_FD + 1, &wait_status, 4) != 4)
            _exit(0);
    }
}

int main(int argc, char **argv)
{
    init_log_path();
    setup_env(); /* FOR_DE_INSTRUMENT: id files vs. oracle (address) files */
    setup_fd();  /* must come after setup_env() */
    if (argc < 2)
    {
        log_line("usage: harness <input_file>\n");
        exit(EXIT_FAILURE);
    }

    collect_traps();
    make_pages_shared();
    setup_shm();
    setup_signal();
    run_forkserver(argv[0], argv[1]);
    return 0;
}