#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "fuzzbiosis_filer.h"
#include "fuzzbiosis_log.h"
#include "fuzzbiosis_mem_track.h" /* __fuzzbiosis_tracking */

/*
 * Tracks every FILE* the target opens (fopen, fopen64, freopen, freopen64,
 * fdopen, tmpfile, tmpfile64, popen) and closes the leftovers on reset. Raw
 * file descriptors (open, openat, pipe, socket, dup, ...) are not
 * redirected; instead the set of open fds is snapshotted once and anything
 * extra is closed on reset.
 *
 * The target is compiled with the FuzzbiosisRedirect LLVM pass, which
 * rewrites every use of those functions (and fclose, pclose) into a call to
 * __fuzzbiosis_<name> below. No -Wl,--wrap flags are needed.
 *
 * This file must NOT be compiled with the FuzzbiosisRedirect pass or with
 * CloneGlobalsPass. Because the pass is not applied here, plain malloc/free
 * and fopen/fclose in this file go straight to libc. Its state has to
 * survive the global restore, so it lives in its own section.
 *
 * When the target is a shared library, link this file into the fuzzer
 * executable with -rdynamic, so every version of the target library binds to
 * this one copy of the tracking state.
 *
 * Reset order per iteration:
 *   __fuzzbiosis_close_open_file_handles();
 *   __fuzzbiosis_free_open_heap();
 *   <restore globals>
 * Streams must be closed before the heap is freed, because a stream may be
 * using a heap buffer the target allocated (setvbuf).
 *
 * Table: open addressing, same scheme as fuzzbiosis_mem_track.c.
 *   - The table is a plain array of slots {FILE *, is_pipe}, f == NULL means
 *     empty; no per-stream nodes and no uthash dependency.
 *   - Home slot by Fibonacci hashing of the FILE pointer.
 *   - Collisions by linear probing; the table doubles when more than half
 *     full.
 *   - Deletion by backward shift, so there are no tombstones.
 *   - Reset scans the array, closes every entry and empties its slot.
 *
 * Tracking is on once __fuzzbiosis_tracking is set (fuzzbiosis_mem_track.c);
 * streams opened before that (e.g. by the target's static constructors) are
 * baseline and never closed. The table is created on first use.
 *
 * Log (fuzzbiosis_log.h): one line per reset that had to close leftover
 * streams or fds, and a line if /proc/self/fd cannot be listed.
 */
#ifndef KEEP
#define KEEP __attribute__((section("fuzzbiosis_state")))
#endif
#define FB_EXPORT __attribute__((visibility("default")))

typedef struct
{
  FILE *f;     /* key; NULL = empty slot */
  int is_pipe; /* 1 if opened by popen, closed with pclose */
} file_slot;

static KEEP file_slot *ftab = NULL;
static KEEP size_t ftab_cap = 0;      /* power of two */
static KEEP unsigned ftab_shift = 64; /* 64 - log2(cap) */
static KEEP size_t ftab_live = 0;

#define MAX_FDS 65536
static KEEP unsigned char baseline_fd[MAX_FDS];
static KEEP int baseline_taken = 0;

/* Scratch list used by for_each_open_fd (zero-initialized, lives in .bss). */
static int fd_list[MAX_FDS];

/* Leftover fds closed by the current reset (for the log). */
static int fds_closed;

static int is_std_stream(FILE *f)
{
  return f == stdin || f == stdout || f == stderr;
}

/* Fibonacci hashing: top bits of p * 2^64/phi. */
static inline size_t fslot_of(const FILE *f)
{
  return (size_t)(((uint64_t)(uintptr_t)f * 0x9E3779B97F4A7C15ULL) >>
                  ftab_shift);
}

static void ftab_init(size_t cap)
{
  file_slot *t = (file_slot *)calloc(cap, sizeof(file_slot)); /* libc */
  if (!t)
  {
    perror("fuzzbiosis: file table");
    abort();
  }
  ftab = t;
  ftab_cap = cap;
  ftab_shift = 64 - (unsigned)__builtin_ctzll(cap);
}

/* Inserts f unless it is already present. */
static void ftab_insert_raw(FILE *f, int is_pipe)
{
  size_t mask = ftab_cap - 1, i = fslot_of(f);
  while (ftab[i].f)
  {
    if (ftab[i].f == f)
      return;
    i = (i + 1) & mask;
  }
  ftab[i].f = f;
  ftab[i].is_pipe = is_pipe;
  ftab_live++;
}

static void ftab_grow(void)
{
  file_slot *old = ftab;
  size_t old_cap = ftab_cap;
  ftab_init(old_cap * 2);
  ftab_live = 0;
  for (size_t i = 0; i < old_cap; i++)
    if (old[i].f)
      ftab_insert_raw(old[i].f, old[i].is_pipe);
  free(old); /* libc */
}

static void track(FILE *f, int is_pipe)
{
  if (!__fuzzbiosis_tracking || f == NULL || is_std_stream(f))
    return;
  if (!ftab)
    ftab_init(64);
  if ((ftab_live + 1) * 2 > ftab_cap)
    ftab_grow();
  ftab_insert_raw(f, is_pipe);
}

/* Removes f if tracked. */
static void untrack(FILE *f)
{
  if (!ftab_live || f == NULL)
    return;
  size_t mask = ftab_cap - 1, i = fslot_of(f);
  while (ftab[i].f != f)
  {
    if (!ftab[i].f)
      return;
    i = (i + 1) & mask;
  }
  /* backward-shift deletion: move later entries of the cluster up */
  size_t j = i;
  for (;;)
  {
    j = (j + 1) & mask;
    if (!ftab[j].f)
      break;
    size_t home = fslot_of(ftab[j].f);
    /* can ftab[j] move to i?  yes if home is not cyclically in (i, j] */
    if ((j > i && (home <= i || home > j)) ||
        (j < i && (home <= i && home > j)))
    {
      ftab[i] = ftab[j];
      i = j;
    }
  }
  ftab[i].f = NULL;
  ftab[i].is_pipe = 0;
  ftab_live--;
}

/* freopen closes the old stream; it reuses it on success. */
static FILE *after_freopen(FILE *r, FILE *stream)
{
  if (r == NULL)
    untrack(stream); /* the old stream is closed even on failure */
  else if (r != stream)
  {
    untrack(stream);
    track(r, 0);
  }
  else
    track(r, 0); /* no-op if already tracked or a standard stream */
  return r;
}

/* ---- replacements the pass redirects to ------------------------------- */

FB_EXPORT FILE *__fuzzbiosis_fopen(const char *path, const char *mode)
{
  FILE *f = fopen(path, mode);
  track(f, 0);
  return f;
}

FB_EXPORT FILE *__fuzzbiosis_fopen64(const char *path, const char *mode)
{
  FILE *f = fopen64(path, mode);
  track(f, 0);
  return f;
}

FB_EXPORT FILE *__fuzzbiosis_freopen(const char *path, const char *mode,
                                     FILE *stream)
{
  return after_freopen(freopen(path, mode, stream), stream);
}

FB_EXPORT FILE *__fuzzbiosis_freopen64(const char *path, const char *mode,
                                       FILE *stream)
{
  return after_freopen(freopen64(path, mode, stream), stream);
}

FB_EXPORT FILE *__fuzzbiosis_fdopen(int fd, const char *mode)
{
  FILE *f = fdopen(fd, mode);
  track(f, 0);
  return f;
}

FB_EXPORT FILE *__fuzzbiosis_tmpfile(void)
{
  FILE *f = tmpfile();
  track(f, 0);
  return f;
}

FB_EXPORT FILE *__fuzzbiosis_tmpfile64(void)
{
  FILE *f = tmpfile64();
  track(f, 0);
  return f;
}

FB_EXPORT FILE *__fuzzbiosis_popen(const char *cmd, const char *type)
{
  FILE *f = popen(cmd, type);
  track(f, 1);
  return f;
}

FB_EXPORT int __fuzzbiosis_fclose(FILE *f)
{
  untrack(f);
  return fclose(f);
}

FB_EXPORT int __fuzzbiosis_pclose(FILE *f)
{
  untrack(f);
  return pclose(f);
}

/* ---- raw fd handling --------------------------------------------------- */

/*
 * Calls cb(fd) for every open fd except the one used to read the directory.
 *
 * Two passes: first collect the fd numbers and close the directory, then call
 * the callback. Returns -1 (errno set) if /proc/self/fd cannot be opened.
 * That way cb may close descriptors without modifying
 * /proc/self/fd while it is still being read, which readdir does not
 * guarantee to handle correctly (entries can be skipped).
 */
static int for_each_open_fd(void (*cb)(int fd))
{
  DIR *d = opendir("/proc/self/fd");
  if (!d)
    return -1;

  int dfd = dirfd(d); /* the directory's own fd shows up in its listing */
  int n = 0;
  struct dirent *e;
  while ((e = readdir(d)) != NULL)
  {
    if (e->d_name[0] < '0' || e->d_name[0] > '9')
      continue;
    int fd = atoi(e->d_name);
    if (fd == dfd)
      continue; /* closed below; must not be reported to cb */
    if (fd >= 0 && fd < MAX_FDS && n < MAX_FDS)
      fd_list[n++] = fd;
  }
  closedir(d);

  for (int i = 0; i < n; i++)
    cb(fd_list[i]);
  return 0;
}

static void mark_baseline(int fd)
{
  if (fd >= 0 && fd < MAX_FDS)
    baseline_fd[fd] = 1;
}

static void close_if_new(int fd)
{
  if (fd > 2 && fd < MAX_FDS && !baseline_fd[fd])
  {
    fds_closed++;
    close(fd);
  }
}

/* ---- control ---------------------------------------------------------- */

FB_EXPORT void __fuzzbiosis_snapshot_fds(void)
{
  memset(baseline_fd, 0, sizeof(baseline_fd));
  if (for_each_open_fd(mark_baseline) < 0)
    FB_LOG("fd snapshot failed (%s): the next reset closes every fd above 2",
           strerror(errno));
  baseline_taken = 1;
}

FB_EXPORT void __fuzzbiosis_keep_fd(int fd)
{
  mark_baseline(fd);
}

FB_EXPORT void __fuzzbiosis_close_open_file_handles(void)
{
  /* 1. Close tracked streams so stdio frees its buffers and the fds. */
  int streams = (int)ftab_live;
  if (ftab_live)
  {
    for (size_t i = 0; i < ftab_cap; i++)
    {
      FILE *f = ftab[i].f;
      if (!f)
        continue;
      if (ftab[i].is_pipe)
        pclose(f);
      else
        fclose(f);
      ftab[i].f = NULL;
      ftab[i].is_pipe = 0;
    }
    ftab_live = 0;
  }

  /* 2. Close any other fd that was not open when the baseline was taken. */
  fds_closed = 0;
  if (baseline_taken && for_each_open_fd(close_if_new) < 0)
    FB_LOG("reset: cannot list fds (%s), leftover fds not closed",
           strerror(errno));

  if (streams || fds_closed)
    FB_LOG("reset: closed %d leftover stream(s), %d leftover fd(s)", streams,
           fds_closed);
}