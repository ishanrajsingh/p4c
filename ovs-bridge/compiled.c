// Runs the C code from p4c-ubpf as a shared library. TABLES has the entries.
#include PROGRAM
#include <string.h>
#include TABLES

struct packet { void *data; };
static void *packet_data(const void *ctx) { return ((const struct packet *)ctx)->data; }
static void *adjust_head(const void *ctx, uint64_t offset) {
    return (int)offset == 0 ? packet_data(ctx) : NULL;
}
static void *map_lookup(const void *map, const void *key) {
    if (map == &DEFAULT_TABLE) return &default_value;
    for (unsigned i = 0; i < NUM_ENTRIES; i++)
        if (!memcmp(key, &entries[i].key, sizeof entries[i].key)) return &entries[i].value;
    return NULL;
}

// Returns the output port, or 0 if the packet does not leave the switch.
unsigned run(void *data, unsigned length, unsigned in_port) {
    ubpf_packet_data = packet_data;
    ubpf_adjust_head = adjust_head;
    ubpf_map_lookup = map_lookup;
    struct packet ctx = {data};
    struct standard_metadata meta = {0};
    meta.input_port = in_port;
    meta.packet_length = length;
    bool pass = entry(&ctx, &meta);
    return pass && meta.output_action == REDIRECT ? meta.output_port : 0;
}
