#define _GNU_SOURCE

#include "da_rust.h"

#include <errno.h>
#include <getopt.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static bool verbose;
// Rust log lines go here: the --log file, or stderr.
static FILE *log_stream;

bool da_rust_log_debug_enabled(void)
{
    return verbose;
}

void da_rust_log_emit(int level, const char *line)
{
    // GLogLevelFlags used by glib_level() in src/lib.rs.
    const char *severity = "info";
    switch (level) {
    case 1 << 3: severity = "error"; break;
    case 1 << 4: severity = "warning"; break;
    case 1 << 7: severity = "debug"; break;
    }
    struct timespec now;
    struct tm local;
    char stamp[32];
    clock_gettime(CLOCK_REALTIME, &now);
    localtime_r(&now.tv_sec, &local);
    strftime(stamp, sizeof stamp, "%Y-%m-%d %H:%M:%S", &local);
    // One call per line: stdio locks the stream, so lines from different threads never mix.
    fprintf(log_stream, "%s.%03ld [%s] %s\n", stamp, now.tv_nsec / 1000000, severity, line);
}

static void usage(FILE *out, const char *program)
{
    fprintf(out, "Usage: %s [-v] [-s DIR] [-l FILE]\n"
                 "  -s, --storage DIR  Storage directory (default: storage under WORK, GC_ROOT or .)\n"
                 "  -l, --log FILE     Append log lines to FILE (default: stderr)\n"
                 "  -v, --verbose      Enable Rust debug logs\n"
                 "  -h, --help         Show this help\n", program);
}

int main(int argc, char **argv)
{
    static const struct option options[] = {
        {"storage", required_argument, NULL, 's'},
        {"log", required_argument, NULL, 'l'},
        {"verbose", no_argument, NULL, 'v'},
        {"help", no_argument, NULL, 'h'},
        {0}
    };
    const char *storage = NULL;
    const char *log_path = NULL;
    int opt;
    while ((opt = getopt_long(argc, argv, "s:l:vh", options, NULL)) != -1) {
        switch (opt) {
        case 's': storage = optarg; break;
        case 'l': log_path = optarg; break;
        case 'v': verbose = true; break;
        case 'h': usage(stdout, argv[0]); return EXIT_SUCCESS;
        default: usage(stderr, argv[0]); return EXIT_FAILURE;
        }
    }
    if (optind != argc || (storage && !*storage) || (log_path && !*log_path)) {
        usage(stderr, argv[0]);
        return EXIT_FAILURE;
    }

    log_stream = stderr;
    if (log_path) {
        log_stream = fopen(log_path, "a");
        if (!log_stream) {
            fprintf(stderr, "cannot open log file %s: %s\n", log_path, strerror(errno));
            return EXIT_FAILURE;
        }
        // Each line reaches the file as soon as it is logged.
        setvbuf(log_stream, NULL, _IOLBF, 0);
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
    // Rust no longer logs after stop, so the stream can be closed.
    if (log_path && fclose(log_stream) != 0) {
        fprintf(stderr, "cannot write log file %s: %s\n", log_path, strerror(errno));
        return EXIT_FAILURE;
    }
    return err ? EXIT_FAILURE : EXIT_SUCCESS;
}
