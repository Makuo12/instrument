#ifndef SHARED_H_
#define SHARED_H_

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <unistd.h>

#include "afl_config.h"
#include "data.h"

/* ------------------------------------------------------------------ */
/* Shared state (defined in shared.c)                                 */
/* ------------------------------------------------------------------ */
#define LOOP_THRESHOLD_FILE "LOOP_THRESHOLD_FILE"
#define ORACLE_LOOP_THRESHOLD_FILE "ORACLE_LOOP_THRESHOLD_FILE"
#define FOR_DE_INSTRUMENT "FOR_DE_INSTRUMENT"

#define META_DATA_FILE "META_DATA_FILE"
#define ORACLE_META_DATA_FILE "ORACLE_META_DATA_FILE"

extern uint32_t *virgin_bits;
extern uint32_t *trace_bits;

/* 1 = write ids to META_DATA_FILE / LOOP_THRESHOLD_FILE (de-instrument mode)
 * 0 = write addresses to ORACLE_* files (oracle mode) */
extern int for_de_instrument;

typedef enum {
    TRAP_DISABLED,
    META_ID_NOT_FOUND,
    META_ID_FOUND
}TrapCheck;

/* ------------------------------------------------------------------ */
/* Provided by each harness (forkserver.c / persistent.c)             */
/* ------------------------------------------------------------------ */

/* Terminate the process on a fatal setup error. The persistent harness
 * links with -Wl,--wrap=exit, where exit() longjmps instead of exiting,
 * so shared.c must not call exit() directly. */
__attribute__((noreturn)) void fatal_exit(int code);

/* ------------------------------------------------------------------ */
/* Setup                                                              */
/* ------------------------------------------------------------------ */

void init_log_path(void); /* reads LOG_FILE */
void setup_env(void);     /* reads FOR_DE_INSTRUMENT -> for_de_instrument */
void setup_fd(void);      /* opens the fds for the current mode; call after setup_env() */
void setup_shm(void);     /* attaches virgin_bits / trace_bits */
void collect_traps(void);
void make_pages_shared(void);

/* ------------------------------------------------------------------ */
/* Logging                                                            */
/* ------------------------------------------------------------------ */

void log_line(const char *fmt, ...);          /* NOT async-signal-safe */
void sig_log(const char *msg, uintptr_t val); /* async-signal-safe */

/* ------------------------------------------------------------------ */
/* Trap-handler helpers (all async-signal-safe)                       */
/* ------------------------------------------------------------------ */

void meta_data_dump(int32_t meta_id, uintptr_t addr);
void loop_threshold_write(int32_t meta_id, int32_t cmp_value, uintptr_t addr);
void record_hit(int32_t idx, uint32_t val, int is_loop);
void setup_signal(void);
void resume_traps(void);

#endif /* SHARED_H_ */