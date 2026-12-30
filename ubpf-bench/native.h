// Lets the generated C run as native code with the same tables and packet
// functions that the JIT uses.
#pragma once
#include <stdint.h>
#include <stddef.h>
struct map;
extern struct map map_Pipe_fwd, map_Pipe_fwd_defaultAction;
void *map_lookup(const struct map *map, const void *key);
void *packet_data(const void *ctx);
void *adjust_head(const void *ctx, uint64_t offset);
#define MAP(name) (&map_##name)
