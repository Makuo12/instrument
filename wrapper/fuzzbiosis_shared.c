#define _GNU_SOURCE
#include "shared.h"
#include <signal.h>
#include <inttypes.h>
#include <stdbool.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/ucontext.h>

/*
 * Trap runtime, in-process version. Linked into libtarget.a with the
 * target (built WITHOUT the redirect pass) and called by the harness
 * (fuzzbiosis_harness.c, fuzzbiosis_runtime_init) once afl-fuzz has created
 * the coverage maps:
 *
 *   init_log_path, setup_env, setup_fd   logging + meta/threshold files
 *   collect_traps                        read the __traps table
 *   make_pages_shared                    make the trap pages writable
 *   setup_shm                            attach virgin_bits / trace_bits
 *   setup_signal                         SIGTRAP -> trap_handler
 *
 * While the target runs, every first hit of a probe is an int3 (SIGTRAP):
 * trap_handler records it in the shared maps (afl-fuzz reads the counters
 * in trace_bits after the run), appends the id to META_DATA_FILE /
 * LOOP_THRESHOLD_FILE (read by remove_edge at the next de-instrumentation),
 * and patches the probe out of the code.
 */

/* ------------------------------------------------------------------ */
/* Shared state                                                       */
/* ------------------------------------------------------------------ */

uint32_t *virgin_bits;
uint32_t *trace_bits;
int for_de_instrument = 0;

static int meta_file_fd = -1;
static int loop_threshold_fd = -1;
static int oracle_meta_file_fd = -1;
static int oracle_loop_threshold_fd = -1;

#define DEFAULT_LOG_PATH "./output/trap_handler.log"
static char log_path[4096] = DEFAULT_LOG_PATH;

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
/* Setup                                                              */
/* ------------------------------------------------------------------ */

void init_log_path(void)
{
    const char *p = getenv("LOG_FILE");
    if (p && *p && strlen(p) < sizeof(log_path))
        strcpy(log_path, p);
}

void setup_env(void)
{
    if (getenv(FOR_DE_INSTRUMENT))
        for_de_instrument = 1;
}

static int open_append_env(const char *env_name)
{
    const char *path = getenv(env_name);
    if (!path || strlen(path) < 2)
    {
        log_line("%s not set\n", env_name);
        fatal_exit(EXIT_FAILURE);
    }

    /* O_APPEND: every write lands at the end, even after a restart. */
    int fd = open(path, O_CREAT | O_RDWR | O_APPEND, 0644);
    if (fd < 0)
    {
        log_line("cannot open %s (%s): %s\n", env_name, path, strerror(errno));
        fatal_exit(EXIT_FAILURE);
    }
    return fd;
}

void setup_fd(void)
{
    if (for_de_instrument)
    {
        loop_threshold_fd = open_append_env(LOOP_THRESHOLD_FILE);
        meta_file_fd = open_append_env(META_DATA_FILE);
    }
    else
    {
        oracle_loop_threshold_fd = open_append_env(ORACLE_LOOP_THRESHOLD_FILE);
        oracle_meta_file_fd = open_append_env(ORACLE_META_DATA_FILE);
    }
}

static FILE *open_read_env(const char *env_name)
{
    const char *path = getenv(env_name);
    FILE *fp = path ? fopen(path, "r") : NULL;
    if (!fp)
    {
        log_line("resume_traps: cannot read %s\n", env_name);
        fatal_exit(EXIT_FAILURE);
    }
    return fp;
}

/* ------------------------------------------------------------------ */
/* Logging                                                            */
/* ------------------------------------------------------------------ */

/* NOT safe to call from signal handlers (stdio + malloc). */
void log_line(const char *fmt, ...)
{
    FILE *log_file = fopen(log_path, "a");
    if (!log_file)
        log_file = stderr; /* fallback */

    va_list ap;
    va_start(ap, fmt);
    vfprintf(log_file, fmt, ap);
    va_end(ap);

    if (log_file != stderr)
        fclose(log_file);
}

/* Async-signal-safe: only open/write/close, no stdio, no malloc. A crash
 * inside malloc or stdio would deadlock log_line() and show up as a hang
 * instead of a crash. Prints "<msg>0x<16 hex digits>\n". */
void sig_log(const char *msg, uintptr_t val)
{
    static const char hex[] = "0123456789abcdef";
    char buf[96];
    size_t n = 0;

    while (*msg && n < 64)
        buf[n++] = *msg++;
    buf[n++] = '0';
    buf[n++] = 'x';
    for (int s = (int)(sizeof(val) * 8) - 4; s >= 0; s -= 4)
        buf[n++] = hex[(val >> s) & 0xf];
    buf[n++] = '\n';

    int fd = open(log_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0)
    {
        (void)!write(fd, buf, n);
        close(fd);
    }
    else
        (void)!write(2, buf, n);
}

/* ------------------------------------------------------------------ */
/* Async-signal-safe formatting + record writers                      */
/* ------------------------------------------------------------------ */

/* format an unsigned pointer-sized integer in decimal, return length (no NUL) */
static size_t fmt_uptr(char *p, uintptr_t u)
{
    char tmp[sizeof(uintptr_t) * 3 + 1];
    size_t n = 0, len = 0;
    do
    {
        tmp[n++] = '0' + (char)(u % 10);
        u /= 10;
    } while (u);
    while (n)
        p[len++] = tmp[--n];
    return len;
}

/* format a signed 32-bit integer in decimal, return length (no NUL) */
static size_t fmt_i32(char *p, int32_t v)
{
    char tmp[12];
    size_t n = 0, len = 0;
    uint32_t u = v < 0 ? (uint32_t)0 - (uint32_t)v : (uint32_t)v;
    if (v < 0)
        p[len++] = '-';
    do
    {
        tmp[n++] = '0' + u % 10;
        u /= 10;
    } while (u);
    while (n)
        p[len++] = tmp[--n];
    return len;
}

/* In oracle mode (FOR_DE_INSTRUMENT unset) the records carry probe
 * ADDRESSES. With the target linked into afl-fuzz, those are addresses in
 * the afl-fuzz binary that produced them, and they change with every
 * relink. De-instrumentation mode records ids, which do not move. */
void meta_data_dump(int32_t meta_id, uintptr_t addr)
{
    char buf[64];
    int fd;
    size_t n = fmt_i32(buf, meta_id);
    if (for_de_instrument)
    {
        fd = meta_file_fd;
    }
    else
    {
        fd = oracle_meta_file_fd;
    }
    buf[n++] = '\n';

    if (write(fd, buf, n) != (ssize_t)n)
        sig_log("meta write failed, addr=", addr);
}

void loop_threshold_write(int32_t meta_id, int32_t cmp_value, uintptr_t addr)
{
    char buf[64];
    int fd;
    size_t n = fmt_i32(buf, meta_id);
    if (for_de_instrument)
    {
        fd = loop_threshold_fd;
    }
    else
    {
        fd = oracle_loop_threshold_fd;
    }
    buf[n++] = ',';
    n += fmt_i32(buf + n, cmp_value);
    buf[n++] = '\n';

    if (write(fd, buf, n) != (ssize_t)n)
        sig_log("threshold write failed, addr=", addr);
}

void record_hit(int32_t idx, uint32_t val, int is_loop)
{
    if (idx < 0 || (uint32_t)idx >= TRAP_VIRGIN_WORDS)
    {
        sig_log("trap index out of range: ", (uintptr_t)(uint32_t)idx);
        abort();
    }
    uint32_t old = virgin_bits[idx];
    if (val <= old)
        return; /* already known (also after a restart: the map is restored) */
    virgin_bits[idx] = val;
    if (old == 0 && !is_loop)
        trace_bits[0]++; /* new edge */
    else
        trace_bits[3]++; /* new or higher loop bucket */
    if (old == 0 && is_loop)
        trace_bits[1]++; /* loop header hit for the first time */
}

bool layout_ok(uint8_t *cmp)
{
    return cmp[0] == 0x3d &&                                      // cmp eax, imm32
           cmp[5] == 0x7e &&                                      // jle rel8
           cmp[16] == 0x83 && cmp[17] == 0xc0 && cmp[18] == 0x01; // addl $1,%eax
}

/* ------------------------------------------------------------------ */
/* SIGTRAP handler                                                    */
/* ------------------------------------------------------------------ */

/* Runs inside afl-fuzz's process, while the target runs. Its patches to the
 * target's code (NOPs over retired probes, raised loop thresholds) persist
 * for the rest of the process: there is no fork that could lose them. */
void trap_handler(int sig, siginfo_t *info, void *ctx)
{
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)ctx;
    uintptr_t rip = (uintptr_t)UC_PC(uc);
    uintptr_t addr = rip - 1;

    /* afl-fuzz is linked -no-pie (base 0x400000), so this still holds. */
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


            if (layout_ok(cmp))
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

void setup_signal(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    /* In-process, a timeout is a SIGALRM that jumps out of the target. Block
     * it while the handler patches code: a jump in the middle of a patch
     * would leave a half-written instruction that every later run executes.
     * A pending timeout is delivered as soon as the handler returns. */
    sigaddset(&sa.sa_mask, SIGALRM);
    sa.sa_sigaction = trap_handler;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigaction(SIGTRAP, &sa, NULL);
}

/* ------------------------------------------------------------------ */
/* Shared memory                                                      */
/* ------------------------------------------------------------------ */

static uint32_t *attach_shm(const char *env_name, size_t nwords)
{
    const char *env = getenv(env_name);
    if (env == NULL)
    {
        /* standalone replay (no afl-fuzz): a private zero-filled map */
        void *p = mmap(NULL, nwords * sizeof(uint32_t), PROT_READ | PROT_WRITE,
                       MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED)
        {
            log_line("anon mmap failed for %s: %s\n", env_name, strerror(errno));
            fatal_exit(EXIT_FAILURE);
        }
        return (uint32_t *)p;
    }

    errno = 0;
    char *endptr = NULL;
    long id = strtol(env, &endptr, 10);
    if (errno != 0 || endptr == env || *endptr != '\0' || id < 0)
    {
        log_line("invalid %s value: %s\n", env_name, env);
        fatal_exit(EXIT_FAILURE);
    }

    struct shmid_ds ds;
    if (shmctl((int)id, IPC_STAT, &ds) == 0 &&
        ds.shm_segsz < nwords * sizeof(uint32_t))
    {
        log_line(
            "%s segment too small (%zu < %zu): fuzzer/harness built with different "
            "config.h?\n",
            env_name, (size_t)ds.shm_segsz, nwords * sizeof(uint32_t));
        fatal_exit(EXIT_FAILURE);
    }

    void *p = shmat((int)id, NULL, 0);
    if (p == (void *)-1)
    {
        log_line("shmat error for %s: %s\n", env_name, strerror(errno));
        fatal_exit(EXIT_FAILURE);
    }
    return (uint32_t *)p;
}

void setup_shm(void)
{
    virgin_bits = attach_shm(SHM_ID, TRAP_VIRGIN_WORDS);
    trace_bits = attach_shm(SHM_ENV_VAR, MAP_SIZE_TRACE);
}

/* ------------------------------------------------------------------ */
/* Trap table + writable trap pages                                   */
/* ------------------------------------------------------------------ */

extern void *__start___traps[];
extern void *__stop___traps[];

typedef struct
{
    void *addr;
    uint32_t id;
    int is_loop;
} trap_entry;

static trap_entry *g_traps;
static size_t g_trap_count;

int compare_traps(const void *a, const void *b)
{
    const trap_entry *ap = a;
    const trap_entry *bp = b;

    if (ap->id > bp->id)
        return 1; // a comes after b
    if (ap->id < bp->id)
        return -1; // a comes before b
    return 0;
}

void collect_traps(void)
{
    size_t n = (size_t)(__stop___traps - __start___traps);
    g_traps = (trap_entry *)malloc(n * sizeof(trap_entry));
    if (!g_traps)
    {
        log_line("collect_traps: oom\n");
        fatal_exit(EXIT_FAILURE);
    }

    size_t kept = 0;
    uint32_t max_id = 0;
    for (size_t i = 0; i < n; i++)
    {
        void *addr = __start___traps[i];
        unsigned char *b = (unsigned char *)addr;

        int is_loop =
            (b[1] == 0x90 && b[2] == 0x90 && b[3] == 0x90 && b[4] == 0x90);
        uint32_t id =
            is_loop ? (b[5] | (b[6] << 8) | (b[7] << 16) | ((uint32_t)b[8] << 24))
                    : (b[1] | (b[2] << 8) | (b[3] << 16) | ((uint32_t)b[4] << 24));

        if (id > max_id)
            max_id = id;

        g_traps[kept++] = (trap_entry){.addr = addr, .id = id, .is_loop = is_loop};
    }
    g_trap_count = kept;

    if (g_trap_count && max_id >= TRAP_VIRGIN_WORDS)
    {
        log_line(
            "highest trap id %u does not fit TRAP_VIRGIN_WORDS (%u): "
            "raise TRAP_VIRGIN_WORDS in AFL++ config.h, then rebuild "
            "afl-fuzz and the harness\n",
            max_id, (unsigned)TRAP_VIRGIN_WORDS);
        fatal_exit(EXIT_FAILURE);
    }
    qsort(g_traps, g_trap_count, sizeof(trap_entry), compare_traps);
}

/* In-process: make the pages that hold traps writable. (Name kept so the
 * harness call does not change; make_traps_writable would describe it.)
 *
 * The forkserver build remapped this range as one MAP_SHARED memfd mapping,
 * so a persistent child's patches survived re-forking. In-process there is
 * no fork per input: a patch stays on its own, and the pages only need to
 * be writable. mprotect changes the permissions in place: no copy of the
 * code, no extra file, no MAP_FIXED over code that is running. */
void make_pages_shared(void)
{
    long pg = sysconf(_SC_PAGESIZE);
    uintptr_t pgmask = ~(uintptr_t)(pg - 1);

    if (!g_trap_count)
        return;

    /* Each trap's full span: 0xcc + 4 id bytes (edge), or for loop headers
     * the 7-byte cmp/jcc before the trap + 0xcc + 4 marker + 4 id bytes.
     * Any byte in that span may be rewritten by the trap handler. */
    uintptr_t lo = UINTPTR_MAX, hi = 0;
    for (size_t i = 0; i < g_trap_count; i++)
    {
        uintptr_t addr = (uintptr_t)g_traps[i].addr;
        uintptr_t start = addr - (g_traps[i].is_loop ? 7 : 0);
        uintptr_t end = addr + (g_traps[i].is_loop ? 12 : 5) - 1; // was 9
        if (start < lo)
            lo = start;
        if (end > hi)
            hi = end;
    }

    uintptr_t base = lo & pgmask;
    size_t len = ((hi & pgmask) + pg) - base;

    if (mprotect((void *)base, len, PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
    {
        log_line("mprotect %p (+%zu) failed: %s\n", (void *)base, len, strerror(errno));
        fatal_exit(EXIT_FAILURE);
    }
}

trap_entry * search_g_trap(const trap_entry* g_traps, ssize_t start, ssize_t len, int32_t value) {
    if (start > len) {
        return NULL;
    }
    ssize_t mid = (len+start) / 2;
    if (g_traps[mid].id == value) {
        return &g_traps[mid];
    } else if (g_traps[mid].id < value) {
        return search_g_trap(g_traps, mid+1, len, value);
    } else {
        return search_g_trap(g_traps, start, mid-1, value);
    }
}

TrapCheck check_trap(const trap_entry entry) {
    const uint8_t * trap = (uint8_t *)entry.addr;
    int32_t id = -1;
    if (*trap == 0x90) return TRAP_DISABLED;
    if (entry.is_loop) {
        memcpy(&id, trap + 5, sizeof id);
    } else {
        memcpy(&id, trap + 1, sizeof id);
    }
    if (entry.id == id) {
        return META_ID_FOUND;
    } else {
        log_line("in memory id: %d-in entry id: %d -> for address %p", id, entry.id, entry.addr);
        return META_ID_NOT_FOUND;
    }
}

void disable_trap(const trap_entry entry) {
    const uint8_t * trap = (uint8_t *)entry.addr;
    switch (check_trap(entry)) {
        case TRAP_DISABLED: {return;}
        case META_ID_NOT_FOUND: {
            fatal_exit(EXIT_FAILURE);
        }
        case META_ID_FOUND: {
            if (entry.is_loop) {
                uint8_t *cmp = trap - 7;
                if (layout_ok(cmp))
                    memset(cmp, 0x90, 19);
                else
                    memset(trap, 0x90, 9);
            }  else {
                memset(trap, 0x90, 5); // cmp(5) + jle(2) + trap/nops/id(9) + addl(3)
            }
        }
    }
    return;
}

void raise_threshold(const trap_entry entry, int32_t threshold)
{
    uint8_t *trap = (uint8_t *)entry.addr;
    if (!entry.is_loop)
        return;

    switch (check_trap(entry))
    {
    case TRAP_DISABLED:
        return;
    case META_ID_NOT_FOUND:
        fatal_exit(EXIT_FAILURE);
        break;
    case META_ID_FOUND:
    {
        uint8_t *cmp = trap - 7;
        int32_t current;
        if (cmp[0] != 0x3d)
            return; // not cmp eax, imm32
        memcpy(&current, cmp + 1, sizeof current);
        if (threshold > current)
            memcpy(cmp + 1, &threshold, sizeof threshold);
        break;
    }
    }
}


/* Patch every trap with this id. Returns how many matched. */
static size_t disable_all(uint32_t id)
{
    size_t matches = 0;
    for (size_t i = 0; i < g_trap_count; i++)
    {
        if (g_traps[i].id == id)
        {
            disable_trap(g_traps[i]);
            matches++;
        }
    }
    return matches;
}

static size_t raise_all(uint32_t id, int32_t threshold)
{
    size_t matches = 0;
    for (size_t i = 0; i < g_trap_count; i++)
    {
        if (g_traps[i].id == id)
        {
            raise_threshold(g_traps[i], threshold);
            matches++;
        }
    }
    return matches;
}

void resume_traps(void) {
    uint32_t id, threshold;
    FILE *threshold_fp;
    FILE *id_fp;
    if (for_de_instrument)
    {
        threshold_fp = open_read_env(LOOP_THRESHOLD_FILE); 
        id_fp = open_read_env(META_DATA_FILE); 
    }
    else
    {
        threshold_fp = open_read_env(ORACLE_LOOP_THRESHOLD_FILE); 
        id_fp = open_read_env(ORACLE_META_DATA_FILE); 
    }
    while (fscanf(threshold_fp, "%" SCNu32 ",%" SCNu32, &id, &threshold) == 2)
    {
        if (raise_all(id, threshold) == 0)
            log_line("threshold id %" PRIu32 " not found\n", id);
    }
    fclose(threshold_fp);

    while (fscanf(id_fp, "%" SCNu32, &id) == 1)
    {
        if (disable_all(id) == 0)
            log_line("meta id %" PRIu32 " not found\n", id);
    }
    fclose(id_fp);
}