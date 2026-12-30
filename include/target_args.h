#ifndef TARGET_ARGS_H
#define TARGET_ARGS_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * The target's arguments for the fork-server harnesses (forkserver.c and
 * persistent.c), from the same setting as the in-process harness
 * (fuzzbiosis_harness.c):
 *
 *   FUZZBIOSIS_TARGET_ARGS   arguments for target_main, split on spaces;
 *                            every "@@" is the input's path
 *                            (default "@@ /dev/null", for pdftotext)
 *
 *   jhead: "@@"     jq: ". @@"     pdftotext: "@@ /dev/null"
 *
 * afl-fuzz still starts the harness as "<harness> @@": the harness needs
 * only the input's path, the rest comes from the variable.
 */
#define TARGET_ARGS_MAX 64
#define TARGET_SPEC_MAX 4096

/* Returns argv for target_main and stores its length in *argc_out. Static
   buffers, not malloc: the target starts with an untouched heap. */
static char **build_target_args(char *argv0, char *input, int *argc_out)
{
    static char spec[TARGET_SPEC_MAX];
    static char *args[TARGET_ARGS_MAX + 1];

    const char *env = getenv("FUZZBIOSIS_TARGET_ARGS");
    if (!env || !*env)
        env = "@@ /dev/null";
    if (strlen(env) >= sizeof(spec))
    {
        fprintf(stderr, "harness: FUZZBIOSIS_TARGET_ARGS is too long\n");
        exit(EXIT_FAILURE);
    }
    strcpy(spec, env);

    int n = 0;
    args[n++] = argv0;
    char *save = NULL;
    for (char *tok = strtok_r(spec, " \t", &save); tok;
         tok = strtok_r(NULL, " \t", &save))
    {
        if (n == TARGET_ARGS_MAX)
        {
            fprintf(stderr, "harness: too many FUZZBIOSIS_TARGET_ARGS\n");
            exit(EXIT_FAILURE);
        }
        args[n++] = strcmp(tok, "@@") ? tok : input;
    }
    args[n] = NULL;
    *argc_out = n;
    return args;
}

#endif
