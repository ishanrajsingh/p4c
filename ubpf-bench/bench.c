// Runs the variants of one program as native code and through the uBPF JIT.
// PROGRAM_H is the header that p4c-ubpf generated for it.
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include PROGRAM_H
#include "ubpf.h"

#define NUM_PACKETS 1024
#define PACKET_SIZE 64
#define HEADER_SIZE 34

// A chained hash table with the lookup3 hash, like the one in P4-OvS.
struct elem {
    struct elem *next;
    uint32_t hash;
    uint32_t pad;
    uint8_t key[8];
    struct Pipe_fwd_value value;
};
struct map {
    uint32_t key_size;  // 0 for the default action
    uint32_t mask;
    struct elem **buckets;
    struct elem *elems;
    struct Pipe_fwd_value value;
};
struct map map_Pipe_fwd, map_Pipe_fwd_defaultAction;

static inline uint32_t rot(uint32_t x, int k) { return (x << k) | (x >> (32 - k)); }

static inline uint32_t hash_key(const void *key, uint32_t len) {
    uint32_t k[2] = {0, 0}, a, b, c;
    if (len == 8) memcpy(k, key, 8); else memcpy(k, key, 4);
    a = b = c = 0xdeadbeef + len;
    a += k[0]; b += k[1];
    c ^= b; c -= rot(b, 14); a ^= c; a -= rot(c, 11); b ^= a; b -= rot(a, 25);
    c ^= b; c -= rot(b, 16); a ^= c; a -= rot(c, 4);  b ^= a; b -= rot(a, 14);
    c ^= b; c -= rot(b, 24);
    return c;
}

__attribute__((noinline)) void *map_lookup(const struct map *map, const void *key) {
    if (map->key_size == 0) return (void *)&map->value;
    uint32_t hash = hash_key(key, map->key_size);
    for (struct elem *e = map->buckets[hash & map->mask]; e; e = e->next)
        if (e->hash == hash && !memcmp(e->key, key, map->key_size)) return &e->value;
    return NULL;
}

struct packet { uint8_t *data; };
__attribute__((noinline)) void *packet_data(const void *ctx) {
    return ((const struct packet *)ctx)->data;
}
__attribute__((noinline)) void *adjust_head(const void *ctx, uint64_t offset) {
    if ((int)offset != 0) abort();  // no program here changes the header length
    return ((const struct packet *)ctx)->data;
}

typedef uint64_t (*program_fn)(void *ctx, struct standard_metadata *meta);
uint64_t native_main(void *, struct standard_metadata *);
uint64_t native_whole(void *, struct standard_metadata *);
uint64_t native_changed(void *, struct standard_metadata *);
uint64_t native_edited(void *, struct standard_metadata *);

// What every variant has to do: get the packet, look up the key, adjust the
// head. The difference to it is the cost of the generated code.
__attribute__((noinline)) static uint64_t calls_only(void *ctx, struct standard_metadata *meta) {
    uint8_t *data = packet_data(ctx);
    struct Pipe_fwd_key key = {0};
#ifdef L3
    uint32_t dst;
    memcpy(&dst, data + 30, 4);
    key.h_ip_dst = __builtin_bswap32(dst);
#else
    uint64_t src;
    memcpy(&src, data + 6, 8);
    key.h_eth_src = __builtin_bswap64(src) >> 16;
#endif
    struct Pipe_fwd_value *value = map_lookup(&map_Pipe_fwd, &key);
    if (!value) value = map_lookup(&map_Pipe_fwd_defaultAction, &key);
    meta->output_port = value->u.Pipe_forward.port;
    adjust_head(ctx, 0);
    return 1;
}

static uint64_t relocate(void *user, const uint8_t *data, uint64_t data_size, const char *symbol,
                         uint64_t offset, uint64_t size) {
    (void)user; (void)data; (void)data_size; (void)offset; (void)size;
    if (!strcmp(symbol, "Pipe_fwd")) return (uint64_t)&map_Pipe_fwd;
    if (!strcmp(symbol, "Pipe_fwd_defaultAction")) return (uint64_t)&map_Pipe_fwd_defaultAction;
    fprintf(stderr, "unknown symbol %s\n", symbol);
    exit(1);
}

static program_fn load_jit(const char *variant) {
    char path[64], *error = NULL;
    static uint8_t elf[1 << 20];
    snprintf(path, sizeof path, "%s_%s.o", PROGRAM, variant);
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(1); }
    size_t len = fread(elf, 1, sizeof elf, f);
    fclose(f);
    struct ubpf_vm *vm = ubpf_create();
    ubpf_toggle_bounds_check(vm, false);
    ubpf_register(vm, 1, "map_lookup", as_external_function_t((void *)map_lookup));
    ubpf_register(vm, 8, "adjust_head", as_external_function_t((void *)adjust_head));
    ubpf_register(vm, 9, "packet_data", as_external_function_t((void *)packet_data));
    ubpf_register_data_relocation(vm, NULL, relocate);
    if (ubpf_load_elf_ex(vm, elf, len, "entry", &error) < 0) {
        fprintf(stderr, "%s: %s\n", path, error); exit(1);
    }
    ubpf_jit_fn fn = ubpf_compile(vm, &error);
    if (!fn) { fprintf(stderr, "%s: %s\n", path, error); exit(1); }
    return (program_fn)fn;  // the second argument is passed on unchanged
}

static uint64_t rng_state = 1;
static uint64_t rng(void) {
    uint64_t z = (rng_state += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

// Entry i has the key base + i. The bytes are in the order used on the wire.
#ifdef L3
#define KEY_BASE 0x0a000000ull
#else
#define KEY_BASE 0x021100000000ull
#endif
static uint32_t table_size;
static uint64_t new_dst(uint64_t i) { return 0x02aa00000000ull + i * 7; }
#ifdef L3
static uint64_t new_src(uint64_t i) { return 0x02bb00000000ull + i * 5; }
#endif

static void fill_table(uint32_t size, bool with_drops) {
    struct map *map = &map_Pipe_fwd;
    free(map->elems);
    free(map->buckets);
    uint32_t buckets = 1;
    while (buckets < size) buckets *= 2;
    table_size = size;
    map->key_size = sizeof(struct Pipe_fwd_key);
    map->mask = buckets - 1;
    map->buckets = calloc(buckets, sizeof *map->buckets);
    map->elems = calloc(size, sizeof *map->elems);
    uint32_t *order = malloc(size * sizeof *order);
    for (uint32_t i = 0; i < size; i++) order[i] = i;
    for (uint32_t i = size - 1; i > 0; i--) {
        uint32_t j = rng() % (i + 1), t = order[i];
        order[i] = order[j]; order[j] = t;
    }
    for (uint32_t i = 0; i < size; i++) {
        struct elem *e = &map->elems[order[i]];
        struct Pipe_fwd_key key = {KEY_BASE + i};
        memcpy(e->key, &key, sizeof key);
        e->hash = hash_key(&key, sizeof key);
        if (with_drops && i % 4 == 3) {
            e->value.action = Pipe_drop;
            e->value.u.Pipe_drop.port = i;
        } else {
            e->value.action = Pipe_forward;
            e->value.u.Pipe_forward.port = i;
            e->value.u.Pipe_forward.dst = new_dst(i);
#ifdef L3
            e->value.u.Pipe_forward.src = new_src(i);
#endif
        }
        e->next = map->buckets[e->hash & map->mask];
        map->buckets[e->hash & map->mask] = e;
    }
    free(order);
    struct Pipe_fwd_value *def = &map_Pipe_fwd_defaultAction.value;
    def->action = Pipe_forward;
    def->u.Pipe_forward.port = 1000000;
    def->u.Pipe_forward.dst = new_dst(1000000);
#ifdef L3
    def->u.Pipe_forward.src = new_src(1000000);
#endif
}

static void put(uint8_t *p, uint64_t value, int bytes) {
    for (int i = bytes - 1; i >= 0; i--, value >>= 8) p[i] = value;
}
static uint16_t ip_checksum(const uint8_t *ip) {
    uint32_t sum = 0;
    for (int i = 0; i < 20; i += 2) if (i != 10) sum += ip[i] << 8 | ip[i + 1];
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return ~sum;
}

static uint8_t packets[NUM_PACKETS][PACKET_SIZE] __attribute__((aligned(64)));
static uint8_t pristine[NUM_PACKETS][PACKET_SIZE];
static uint32_t entry_of[NUM_PACKETS];

static void fill_packets(int hit_percent) {
    for (int n = 0; n < NUM_PACKETS; n++) {
        uint8_t *p = pristine[n];
        for (int i = 0; i < PACKET_SIZE; i++) p[i] = rng();
        bool hit = (int)(rng() % 100) < hit_percent;
        uint32_t i = hit ? rng() % table_size : 1000000;
        entry_of[n] = i;
#ifdef L3
        put(p + 30, KEY_BASE + i, 4);
#else
        put(p + 6, KEY_BASE + i, 6);
#endif
        put(p + 12, 0x800, 2);
        p[14] = 0x45;
        p[22] = 64;
        put(p + 24, ip_checksum(p + 14), 2);
    }
    memcpy(packets, pristine, sizeof packets);
}

// Compares output packet, port and drop decision with an implementation that
// does not share any code with the generated programs.
static int check(const char *name, program_fn fn) {
    int errors = 0, dropped = 0, other = 0;
    for (int n = 0; n < NUM_PACKETS; n++) {
        uint8_t got[PACKET_SIZE + 8], want[PACKET_SIZE + 8];
        memset(got, 0xee, sizeof got);
        memcpy(got, pristine[n], PACKET_SIZE);
        uint32_t len = PACKET_SIZE, i = entry_of[n];
        int kind = n % 8;
        if (kind == 0) put(got + 12, 0x86dd, 2);   // not IPv4
        if (kind == 1) len = 20 + n / 8 % 14;      // too short for IPv4
        if (kind == 2) len = n / 8 % 14;           // too short for Ethernet
        if (kind == 3) got[22] = n / 8 % 3;        // TTL of 0, 1 or 2
        put(got + 24, ip_checksum(got + 14), 2);
        memcpy(want, got, sizeof got);
        bool pass = true, sent = false, parsed = len >= 14 && (kind == 0 || len >= HEADER_SIZE);
        bool drop_entry = i != 1000000 && i % 4 == 3;
#ifdef L3
        if (parsed && kind != 0) {
            if (want[22] <= 1) pass = false;
            else if (drop_entry) pass = false;
            else {
                sent = true;
                put(want, new_dst(i), 6);
                put(want + 6, new_src(i), 6);
                want[22]--;
                put(want + 24, ip_checksum(want + 14), 2);
            }
        }
#else
        if (parsed) {
            if (drop_entry) pass = false;
            else { sent = true; put(want, new_dst(i), 6); }
        }
#endif
        struct packet ctx = {got};
        struct standard_metadata meta = {0};
        meta.packet_length = len;
        uint64_t ret = fn(&ctx, &meta);
        bool ok = !memcmp(got, want, sizeof got) && ret == pass;
        if (sent) ok &= meta.output_action == REDIRECT && meta.output_port == i;
        else if (pass) ok &= meta.output_action != REDIRECT;
        if (!ok && errors++ < 3)
            printf("%s: packet %d (kind %d, length %u) is wrong\n", name, n, kind, len);
        dropped += !pass;
        other += pass && !sent;
    }
    printf("  %-16s %s (%d dropped, %d without output port)\n", name, errors ? "WRONG" : "ok", dropped, other);
    return errors;
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e9 + t.tv_nsec;
}
static uint64_t sink;
// Time for 32 passes over all packets, which keeps the TTL above 1.
static double measure(program_fn volatile fn) {
    memcpy(packets, pristine, sizeof packets);
    double start = now();
    for (int pass = 0; pass < 32; pass++)
        for (int n = 0; n < NUM_PACKETS; n++) {
            struct packet ctx = {packets[n]};
            struct standard_metadata meta = {0};
            meta.packet_length = PACKET_SIZE;
            sink += fn(&ctx, &meta) + meta.output_port;
        }
    return (now() - start) / (32 * NUM_PACKETS);
}
static int compare(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

int main(void) {
    enum { NUM_FNS = 9 };
    const char *names[NUM_FNS] = {"calls only", "native main", "native whole", "native changed", "native edited",
                                  "jit main", "jit whole", "jit changed", "jit edited"};
    program_fn fns[NUM_FNS] = {calls_only, native_main, native_whole, native_changed, native_edited,
                               load_jit("main"), load_jit("whole"), load_jit("changed"), load_jit("edited")};
    int errors = 0;
    printf("%s: checking %d packets\n", PROGRAM, NUM_PACKETS);
    fill_table(4096, true);
    fill_packets(75);
    for (int f = 1; f < NUM_FNS; f++) errors += check(names[f], fns[f]);
    if (errors) return 1;

    static const struct { uint32_t size; int hits; } configs[] = {
        {16, 100}, {4096, 100}, {65535, 100}, {4096, 50}, {4096, 0}};
    enum { NUM_CONFIGS = 5, SAMPLES = 201 };
    static double result[NUM_CONFIGS][NUM_FNS][SAMPLES];
    for (int c = 0; c < NUM_CONFIGS; c++) {
        fill_table(configs[c].size, false);
        fill_packets(configs[c].hits);
        for (int f = 0; f < NUM_FNS; f++) measure(fns[f]);
        for (int s = 0; s < SAMPLES; s++)  // interleaved, so that all see the same noise
            for (int f = 0; f < NUM_FNS; f++) result[c][f][s] = measure(fns[f]);
    }
    printf("%s: ns per packet, median (10th to 90th percentile)\n%-16s", PROGRAM, "entries, hits");
    for (int c = 0; c < NUM_CONFIGS; c++) printf("%13u, %3d%%  ", configs[c].size, configs[c].hits);
    printf("\n");
    for (int f = 0; f < NUM_FNS; f++) {
        printf("%-16s", names[f]);
        for (int c = 0; c < NUM_CONFIGS; c++) {
            double *r = result[c][f];
            qsort(r, SAMPLES, sizeof *r, compare);
            printf(" %5.1f (%4.1f to %4.1f)", r[SAMPLES / 2], r[SAMPLES / 10], r[SAMPLES * 9 / 10]);
        }
        printf("\n");
    }
    return 0;
}
