/*
 * Standalone test of the Fuzzbiosis harness and its tracking: no afl-fuzz.
 *
 * Does what afl-fuzz's in-process executor does: fuzzbiosis_runtime_init()
 * once, then LLVMFuzzerTestOneInput() for every input. Every call after the
 * first starts with the reset (files, heap, mappings, globals). Calling
 * target_main() directly, as before, would skip all of that.
 *
 *   ./mem_test [input files...]    default: three built-in inputs
 *   ROUNDS=N                       times through the inputs (default 100)
 *   FUZZBIOSIS_DEBUG_RESET=1       log what each reset reclaims to LOG_FILE
 *   FUZZBIOSIS_TARGET_ARGS="-"     give the input on stdin (mem_test reads cin)
 *
 * Do NOT build this file with the redirect pass: it is the test's own main().
 * The target's main() becomes target_main through the pass.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void fuzzbiosis_runtime_init(void);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static char *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
    {
        perror(path);
        exit(1);
    }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = malloc(n ? n : 1);
    if (!buf || fread(buf, 1, n, f) != (size_t)n)
    {
        perror(path);
        exit(1);
    }
    fclose(f);
    *len = (size_t)n;
    return buf;
}

int main(int argc, char **argv)
{
    /* "leak" makes the -DLEAK_TEST build of mem_test leak one Word. */
    static const char *builtin[] = {"hello", "leak", "a_word_longer_than_sixteen_chars"};
    int n = argc > 1 ? argc - 1 : 3;
    char **data = calloc(n, sizeof(char *));
    size_t *len = calloc(n, sizeof(size_t));
    for (int i = 0; i < n; i++)
    {
        if (argc > 1)
            data[i] = read_file(argv[i + 1], &len[i]);
        else
        {
            data[i] = (char *)builtin[i];
            len[i] = strlen(builtin[i]);
        }
    }

    int rounds = getenv("ROUNDS") ? atoi(getenv("ROUNDS")) : 100;

    fuzzbiosis_runtime_init();
    for (int r = 0; r < rounds; r++)
        for (int i = 0; i < n; i++)
            LLVMFuzzerTestOneInput((const uint8_t *)data[i], len[i]);

    printf("ran %d inputs x %d rounds\n", n, rounds);
    return 0;
}