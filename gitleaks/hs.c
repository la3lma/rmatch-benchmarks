#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if __has_include(<hs/hs.h>)
#include <hs/hs.h>
#else
#include <hs.h>
#endif

typedef struct { const char *data; unsigned len; } line;
typedef struct { char *buf; line *rows; unsigned count; } table;

static void fail(const char *msg) {
    fprintf(stderr, "hs: %s\n", msg);
    exit(EXIT_FAILURE);
}

static uint64_t now_ns(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) fail("clock failed");
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static void *alloc(size_t count, size_t size) {
    void *p = calloc(count ? count : 1, size);
    if (!p) fail("allocation failed");
    return p;
}

/* LF is the only delimiter. Record lengths are independent of embedded NULs. */
static table load(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f || fseek(f, 0, SEEK_END)) fail("input open failed");
    long end = ftell(f);
    if (end < 0 || fseek(f, 0, SEEK_SET)) fail("input size failed");
    size_t size = (size_t)end;
    table t = { .buf = alloc(size, 1) };
    if (fread(t.buf, 1, size, f) != size || fclose(f)) fail("input read failed");
    if (size && t.buf[size - 1] != '\n') fail("expected LF-terminated input");
    size_t n = 0;
    for (size_t i = 0; i < size; ++i) n += t.buf[i] == '\n';
    if (n > UINT32_MAX) fail("too many lines");
    t.rows = alloc(n, sizeof(line));
    for (size_t i = 0, start = 0; i < size; ++i) {
        if (t.buf[i] != '\n') continue;
        if (i - start > UINT_MAX) fail("line too long");
        t.buf[i] = 0;
        t.rows[t.count++] = (line){t.buf + start, (unsigned)(i - start)};
        start = i + 1;
    }
    return t;
}

static void audit(table patterns) {
    unsigned *unsupported = alloc(patterns.count, sizeof(*unsupported));
    unsigned count = 0;
    for (unsigned i = 0; i < patterns.count; ++i) {
        line p = patterns.rows[i];
        hs_database_t *db = NULL;
        hs_compile_error_t *error = NULL;
        /* Hyperscan takes NUL-terminated expressions, so reject embedded NULs. */
        hs_error_t status = memchr(p.data, 0, p.len) ? HS_COMPILER_ERROR :
            hs_compile(p.data, HS_FLAG_SINGLEMATCH, HS_MODE_BLOCK, NULL, &db, &error);
        if (status == HS_COMPILER_ERROR) unsupported[count++] = i;
        else if (status != HS_SUCCESS) fail("audit failed");
        if (error) hs_free_compile_error(error);
        if (db) hs_free_database(db);
    }
    printf("{\"unsupported\":[");
    for (unsigned i = 0; i < count; ++i) printf("%s%u", i ? "," : "", unsupported[i]);
    puts("]}");
    free(unsupported);
}

static int on_match(unsigned id, unsigned long long from, unsigned long long to,
                    unsigned flags, void *ctx) {
    (void)from; (void)to; (void)flags;
    uint64_t *bits = ctx;
    bits[id / 64] |= UINT64_C(1) << (id % 64);
    return 0;
}

static uint64_t emit(const char *path, const uint64_t *bits, unsigned rows, size_t words) {
    FILE *f = fopen(path, "wb");
    if (!f) fail("output open failed");
    uint64_t hits = 0;
    for (unsigned r = 0; r < rows; ++r) {
        for (size_t w = 0; w < words; ++w) {
            uint64_t x = *bits++;
            for (; x; x &= x - 1) {
                uint32_t id = (uint32_t)(64 * w + __builtin_ctzll(x));
                uint32_t pair[2] = {htonl(r), htonl(id)};
                if (fwrite(pair, sizeof(pair), 1, f) != 1) fail("output write failed");
                ++hits;
            }
        }
    }
    if (fclose(f)) fail("output close failed");
    return hits;
}

static void scan(table patterns, table input, const char *out, unsigned passes) {
    unsigned n = patterns.count;
    if (!n) fail("no expressions");
    size_t words = ((size_t)n + 63) / 64;
    size_t stride = words * sizeof(uint64_t);
    uint64_t *first = alloc(input.count, stride);
    uint64_t *again = passes > 1 ? alloc(input.count, stride) : NULL;
    uint64_t *times = alloc(passes, sizeof(*times));

    uint64_t start = now_ns();
    const char **expr = alloc(n, sizeof(*expr));
    unsigned *flags = alloc(n, sizeof(*flags)), *ids = alloc(n, sizeof(*ids));
    for (unsigned i = 0; i < n; ++i) {
        expr[i] = patterns.rows[i].data;
        if (memchr(expr[i], 0, patterns.rows[i].len)) fail("embedded NUL in expression");
        flags[i] = HS_FLAG_SINGLEMATCH;
        ids[i] = i;
    }
    hs_database_t *db = NULL;
    hs_compile_error_t *error = NULL;
    hs_scratch_t *scratch = NULL;
    if (hs_compile_multi(expr, flags, ids, n, HS_MODE_BLOCK, NULL, &db, &error) != HS_SUCCESS) {
        if (error) {
            fprintf(stderr, "hs: compile index %d\n", error->expression);
            hs_free_compile_error(error);
        }
        fail("compile failed");
    }
    if (hs_alloc_scratch(db, &scratch) != HS_SUCCESS) fail("scratch allocation failed");
    uint64_t setup = now_ns() - start;
    size_t db_bytes, scratch_bytes;
    if (hs_database_size(db, &db_bytes) != HS_SUCCESS ||
        hs_scratch_size(scratch, &scratch_bytes) != HS_SUCCESS) fail("size query failed");

    for (unsigned p = 0; p < passes; ++p) {
        uint64_t *bits = p ? again : first;
        start = now_ns();
        memset(bits, 0, input.count * stride);
        for (unsigned r = 0; r < input.count; ++r) {
            line row = input.rows[r];
            if (hs_scan(db, row.data, row.len, 0, scratch, on_match, bits + r * words)
                != HS_SUCCESS) fail("scan failed");
        }
        times[p] = now_ns() - start;
        if (p && memcmp(first, again, input.count * stride)) fail("inconsistent results");
    }
    uint64_t hits = emit(out, first, input.count, words);
    char *info = NULL;
    if (hs_database_info(db, &info) != HS_SUCCESS || !info) fail("no database info");
    puts(info);
    free(info);
    printf("{\"setup_ns\":%" PRIu64 ",\"scans_ns\":[", setup);
    for (unsigned p = 0; p < passes; ++p) printf("%s%" PRIu64, p ? "," : "", times[p]);
    printf("],\"hits\":%" PRIu64 ",\"db_bytes\":%zu,\"scratch_bytes\":%zu}\n",
           hits, db_bytes, scratch_bytes);
    hs_free_scratch(scratch);
    hs_free_database(db);
    free(expr); free(flags); free(ids); free(times); free(first); free(again);
    free(input.rows); free(input.buf);
}

int main(int argc, char **argv) {
    if (argc != 6) fail("usage: hs patterns.txt inputs.txt hits.bin scan|audit passes");
    if (hs_valid_platform() != HS_SUCCESS) fail("unsupported platform");
    table patterns = load(argv[1]);
    if (!strcmp(argv[4], "audit")) audit(patterns);
    else if (!strcmp(argv[4], "scan")) {
        char *end;
        errno = 0;
        unsigned long passes = strtoul(argv[5], &end, 10);
        if (errno || *end || !passes || passes > UINT_MAX) fail("invalid pass count");
        scan(patterns, load(argv[2]), argv[3], (unsigned)passes);
    } else fail("invalid mode");
    free(patterns.rows); free(patterns.buf);
    return fflush(stdout) || ferror(stdout) ? EXIT_FAILURE : EXIT_SUCCESS;
}
