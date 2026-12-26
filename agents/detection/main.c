#define _GNU_SOURCE

#include "da_rust.h"

#include <getopt.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool verbose;

bool da_rust_log_debug_enabled(void)
{
    return verbose;
}

void da_rust_log_emit(int level, const char *line)
{
    // GLogLevelFlags used by glib_level() in rust/src/lib.rs.
    const char *severity = "info";
    switch (level) {
    case 1 << 3: severity = "error"; break;
    case 1 << 4: severity = "warning"; break;
    case 1 << 7: severity = "debug"; break;
    }
    fprintf(stderr, "[%s] %s\n", severity, line);
}

static void usage(FILE *out, const char *program)
{
    fprintf(out, "Usage: %s [-v] [-s DIR]\n"
                 "  -s, --storage DIR  Storage directory (default: storage under WORK, GC_ROOT or .)\n"
                 "  -v, --verbose      Enable Rust debug logs\n"
                 "  -h, --help         Show this help\n", program);
}

int main(int argc, char **argv)
{
    static const struct option options[] = {
        {"storage", required_argument, NULL, 's'},
        {"verbose", no_argument, NULL, 'v'},
        {"help", no_argument, NULL, 'h'},
        {0}
    };
    const char *storage = NULL;
    int opt;
    while ((opt = getopt_long(argc, argv, "s:vh", options, NULL)) != -1) {
        switch (opt) {
        case 's': storage = optarg; break;
        case 'v': verbose = true; break;
        case 'h': usage(stdout, argv[0]); return EXIT_SUCCESS;
        default: usage(stderr, argv[0]); return EXIT_FAILURE;
        }
    }
    if (optind != argc || (storage && !*storage)) {
        usage(stderr, argv[0]);
        return EXIT_FAILURE;
    }

    // Block before Rust spawns threads so only this thread consumes shutdown signals.
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    int err = pthread_sigmask(SIG_BLOCK, &signals, NULL);
    if (err) {
        fprintf(stderr, "pthread_sigmask: %s\n", strerror(err));
        return EXIT_FAILURE;
    }

    char *default_storage = NULL;
    if (!storage) {
        const char *root = getenv("WORK");
        if (!root || !*root)
            root = getenv("GC_ROOT");
        if (!root || !*root)
            root = ".";
        if (asprintf(&default_storage, "%s/storage", root) < 0) {
            perror("asprintf");
            return EXIT_FAILURE;
        }
        storage = default_storage;
    }
    bool initialized = da_rust_init(storage);
    free(default_storage);
    if (!initialized) {
        fprintf(stderr, "da_rust_init failed\n");
        return EXIT_FAILURE;
    }
    if (!da_rust_start()) {
        fprintf(stderr, "da_rust_start failed\n");
        return EXIT_FAILURE;
    }

    int signo;
    err = sigwait(&signals, &signo);
    if (err)
        fprintf(stderr, "sigwait: %s\n", strerror(err));
    da_rust_stop();
    return err ? EXIT_FAILURE : EXIT_SUCCESS;
}
