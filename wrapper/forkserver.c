#define _GNU_SOURCE
#include <signal.h>
#include <sys/ucontext.h>
#include <sys/wait.h>

#include "shared.h"
#include "target_args.h"

extern int target_main(int argc, char **argv);
// extern void __reset_loop_counters(void);

/* exit() is not wrapped in the fork-server build, so a normal exit is fine. */
void fatal_exit(int code)
{
    exit(code);
}

/* ------------------------------------------------------------------ */
/* Fork server                                                        */
/* ------------------------------------------------------------------ */

static void run_forkserver(char *argv0, char *input)
{
    uint32_t msg = 1;
    int standalone = !getenv(SHM_ENV_VAR) || write(FORKSRV_FD + 1, &msg, 4) != 4;

    int target_argc;
    char **args = build_target_args(argv0, input, &target_argc);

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
            int rc = target_main(target_argc, args);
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