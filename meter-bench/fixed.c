#include "ebpf_kernel.h"

#include <stdbool.h>
#include <linux/if_ether.h>
#include "psa.h"

#define EBPF_MASK(t, w) ((((t)(1)) << (w)) - (t)1)
#define BYTES(w) ((w) / 8)
#define write_partial(a, s, v) do { u8 mask = EBPF_MASK(u8, s); *((u8*)a) = ((*((u8*)a)) & ~mask) | (((v) >> (8 - (s))) & mask); } while (0)
#define write_partial_ex(a, w, s, v) do { *((u8*)a) = ((*((u8*)a)) & ~(EBPF_MASK(u8, w) << s)) | (v << s) ; } while (0)
#define write_byte(base, offset, v) do { *(u8*)((base) + (offset)) = (v); } while (0)
#define PTR_DIFF_BYTES(b, o) (ssize_t)((u8*)(b) - (u8*)(o))
#define bpf_trace_message(fmt, ...)


#define CLONE_MAX_PORTS 64
#define CLONE_MAX_INSTANCES 1
#define CLONE_MAX_CLONES (CLONE_MAX_PORTS * CLONE_MAX_INSTANCES)
#define CLONE_MAX_SESSIONS 1024

#ifndef PSA_PORT_RECIRCULATE
#define PSA_PORT_RECIRCULATE 0
#endif
#define P4C_PSA_PORT_RECIRCULATE 0xfffffffa

#define DEVMAP_SIZE 256

struct internal_metadata {
    __u16 pkt_ether_type;
} __attribute__((aligned(4)));

struct list_key_t {
    __u32 port;
    __u16 instance;
};
typedef struct list_key_t elem_t;

struct element {
    struct clone_session_entry entry;
    elem_t next_id;
} __attribute__((aligned(4)));


struct empty_t {
};
struct ethernet_t {
    u64 dstAddr; /* EthernetAddress */
    u64 srcAddr; /* EthernetAddress */
    u16 etherType; /* bit<16> */
    u8 ebpf_valid;
};
struct ipv4_t {
    u8 version; /* bit<4> */
    u8 ihl; /* bit<4> */
    u8 diffserv; /* bit<8> */
    u16 totalLen; /* bit<16> */
    u16 identification; /* bit<16> */
    u8 flags; /* bit<3> */
    u16 fragOffset; /* bit<13> */
    u8 ttl; /* bit<8> */
    u8 protocol; /* bit<8> */
    u16 hdrChecksum; /* bit<16> */
    u32 srcAddr; /* bit<32> */
    u32 dstAddr; /* bit<32> */
    u8 ebpf_valid;
};
struct ipv6_t {
    u8 version; /* bit<4> */
    u8 trafficClass; /* bit<8> */
    u32 flowLabel; /* bit<20> */
    u16 payloadLength; /* bit<16> */
    u8 nextHeader; /* bit<8> */
    u8 hopLimit; /* bit<8> */
    u8 srcAddr[16]; /* bit<128> */
    u8 dstAddr[16]; /* bit<128> */
    u8 ebpf_valid;
};
struct mpls_t {
    u32 label; /* bit<20> */
    u8 tc; /* bit<3> */
    u8 stack; /* bit<1> */
    u8 ttl; /* bit<8> */
    u8 ebpf_valid;
};
struct udp_t {
    u16 srcPort; /* bit<16> */
    u16 dstPort; /* bit<16> */
    u16 length; /* bit<16> */
    u16 checksum; /* bit<16> */
    u8 ebpf_valid;
};
struct fwd_metadata_t {
};
struct metadata {
    struct fwd_metadata_t fwd_metadata; /* fwd_metadata_t */
};
struct headers {
    struct ethernet_t ethernet; /* ethernet_t */
    struct ipv4_t ipv4; /* ipv4_t */
};
struct meter_value {
    u64 pir_period; /* bit<64> */
    u64 pir_unit_per_period; /* bit<64> */
    u64 cir_period; /* bit<64> */
    u64 cir_unit_per_period; /* bit<64> */
    u64 pbs; /* bit<64> */
    u64 cbs; /* bit<64> */
    u64 pbs_left; /* bit<64> */
    u64 cbs_left; /* bit<64> */
    u64 time_p; /* bit<64> */
    u64 time_c; /* bit<64> */
};
typedef u8 ingress_meter1_key;
struct indirect_meter {
    struct meter_value value; /* struct meter_value */
    struct bpf_spin_lock lock; /* struct bpf_spin_lock */
};

struct lookup_tbl_val {
    u32 table[2048];
};

struct hdr_md {
    struct headers cpumap_hdr;
    struct metadata cpumap_usermeta;
    __u8 __hook;
};

struct xdp2tc_base {
    __u16 pkt_ether_type;
    __u16 pass_to_kernel;
} __attribute__((aligned(4)));
struct xdp2tc_metadata {
    struct xdp2tc_base base;
    __u32 packetOffsetInBits;
    struct psa_ingress_output_metadata_t ostd;
    struct headers headers;
} __attribute__((aligned(4)));

REGISTER_START()
REGISTER_TABLE_INNER(clone_session_tbl_inner, BPF_MAP_TYPE_HASH, elem_t, struct element, 64, 1, 1)
BPF_ANNOTATE_KV_PAIR(clone_session_tbl_inner, elem_t, struct element)
REGISTER_TABLE_OUTER(clone_session_tbl, BPF_MAP_TYPE_ARRAY_OF_MAPS, __u32, __u32, 1024, 1, clone_session_tbl_inner)
BPF_ANNOTATE_KV_PAIR(clone_session_tbl, __u32, __u32)
REGISTER_TABLE_INNER(multicast_grp_tbl_inner, BPF_MAP_TYPE_HASH, elem_t, struct element, 64, 2, 2)
BPF_ANNOTATE_KV_PAIR(multicast_grp_tbl_inner, elem_t, struct element)
REGISTER_TABLE_OUTER(multicast_grp_tbl, BPF_MAP_TYPE_ARRAY_OF_MAPS, __u32, __u32, 1024, 2, multicast_grp_tbl_inner)
BPF_ANNOTATE_KV_PAIR(multicast_grp_tbl, __u32, __u32)
REGISTER_TABLE(ingress_meter1, BPF_MAP_TYPE_HASH, ingress_meter1_key, struct indirect_meter, 1)
BPF_ANNOTATE_KV_PAIR(ingress_meter1, ingress_meter1_key, struct indirect_meter)
REGISTER_TABLE(hdr_md_cpumap, BPF_MAP_TYPE_PERCPU_ARRAY, u32, struct hdr_md, 2)
BPF_ANNOTATE_KV_PAIR(hdr_md_cpumap, u32, struct hdr_md)
REGISTER_TABLE(xdp2tc_shared_map, BPF_MAP_TYPE_PERCPU_ARRAY, u32, struct xdp2tc_metadata, 1)
BPF_ANNOTATE_KV_PAIR(xdp2tc_shared_map, u32, struct xdp2tc_metadata)
REGISTER_TABLE(tx_port, BPF_MAP_TYPE_DEVMAP, u32, struct bpf_devmap_val, 256)
BPF_ANNOTATE_KV_PAIR(tx_port, u32, struct bpf_devmap_val)
REGISTER_TABLE(crc_lookup_tbl, BPF_MAP_TYPE_ARRAY, u32, struct lookup_tbl_val, 1)
BPF_ANNOTATE_KV_PAIR(crc_lookup_tbl, u32, struct lookup_tbl_val)
REGISTER_END()

static __always_inline
void crc16_update(u16 * reg, const u8 * data, u16 data_size, const u16 poly) {
    if (data_size <= 8)
        data += data_size - 1;
    #pragma clang loop unroll(full)
    for (u16 i = 0; i < data_size; i++) {
        bpf_trace_message("CRC16: data byte: %x\n", *data);
        *reg ^= *data;
        for (u8 bit = 0; bit < 8; bit++) {
            *reg = (*reg) & 1 ? ((*reg) >> 1) ^ poly : (*reg) >> 1;
        }
        if (data_size <= 8)
            data--;
        else
            data++;
    }
}
static __always_inline u16 crc16_finalize(u16 reg) {
    return reg;
}
static __always_inline
void crc32_update(u32 * reg, const u8 * data, u16 data_size, const u32 poly) {
    u32* current = (u32*) data;
    struct lookup_tbl_val* lookup_table;
    u32 index = 0;
    lookup_table = BPF_MAP_LOOKUP_ELEM(crc_lookup_tbl, &index);
    u32 lookup_key = 0;
    u32 lookup_value = 0;
    u32 lookup_value1 = 0;
    u32 lookup_value2 = 0;
    u32 lookup_value3 = 0;
    u32 lookup_value4 = 0;
    u32 lookup_value5 = 0;
    u32 lookup_value6 = 0;
    u32 lookup_value7 = 0;
    u32 lookup_value8 = 0;
    u16 tmp = 0;
    if (lookup_table != NULL) {
        for (u16 i = data_size; i >= 8; i -= 8) {
            /* Vars one and two will have swapped byte order if data_size == 8 */
            if (data_size == 8) current = data + 4;
            bpf_trace_message("CRC32: data dword: %x\n", *current);
            u32 one = (data_size == 8 ? __builtin_bswap32(*current--) : *current++) ^ *reg;
            bpf_trace_message("CRC32: data dword: %x\n", *current);
            u32 two = (data_size == 8 ? __builtin_bswap32(*current--) : *current++);
            lookup_key = (one & 0x000000FF);
            lookup_value8 = lookup_table->table[(u16)(1792 + (u8)lookup_key)];
            lookup_key = (one >> 8) & 0x000000FF;
            lookup_value7 = lookup_table->table[(u16)(1536 + (u8)lookup_key)];
            lookup_key = (one >> 16) & 0x000000FF;
            lookup_value6 = lookup_table->table[(u16)(1280 + (u8)lookup_key)];
            lookup_key = one >> 24;
            lookup_value5 = lookup_table->table[(u16)(1024 + (u8)(lookup_key))];
            lookup_key = (two & 0x000000FF);
            lookup_value4 = lookup_table->table[(u16)(768 + (u8)lookup_key)];
            lookup_key = (two >> 8) & 0x000000FF;
            lookup_value3 = lookup_table->table[(u16)(512 + (u8)lookup_key)];
            lookup_key = (two >> 16) & 0x000000FF;
            lookup_value2 = lookup_table->table[(u16)(256 + (u8)lookup_key)];
            lookup_key = two >> 24;
            lookup_value1 = lookup_table->table[(u8)(lookup_key)];
            *reg = lookup_value8 ^ lookup_value7 ^ lookup_value6 ^ lookup_value5 ^
                   lookup_value4 ^ lookup_value3 ^ lookup_value2 ^ lookup_value1;
            tmp += 8;
        }
        volatile int std_algo_lookup_key = 0;
        if (data_size < 8) {
            unsigned char *currentChar = (unsigned char *) current;
            currentChar += data_size - 1;
            for (u16 i = tmp; i < data_size; i++) {
                bpf_trace_message("CRC32: data byte: %x\n", *currentChar);
                std_algo_lookup_key = (u32)(((*reg) & 0xFF) ^ *currentChar--);
                if (std_algo_lookup_key >= 0) {
                    lookup_value = lookup_table->table[(u8)(std_algo_lookup_key & 255)];
                }
                *reg = ((*reg) >> 8) ^ lookup_value;
            }
        } else {
            /* Consume data not processed by slice-by-8 algorithm above, these data are in network byte order */
            unsigned char *currentChar = (unsigned char *) current;
            for (u16 i = tmp; i < data_size; i++) {
                bpf_trace_message("CRC32: data byte: %x\n", *currentChar);
                std_algo_lookup_key = (u32)(((*reg) & 0xFF) ^ *currentChar++);
                if (std_algo_lookup_key >= 0) {
                    lookup_value = lookup_table->table[(u8)(std_algo_lookup_key & 255)];
                }
                *reg = ((*reg) >> 8) ^ lookup_value;
            }
        }
    }
}
static __always_inline u32 crc32_finalize(u32 reg) {
    return reg ^ 0xFFFFFFFF;
}
inline u16 csum16_add(u16 csum, u16 addend) {
    u16 res = csum;
    res += addend;
    return (res + (res < addend));
}
inline u16 csum16_sub(u16 csum, u16 addend) {
    return csum16_add(csum, ~addend);
}
static __always_inline
int do_for_each(SK_BUFF *skb, void *map, unsigned int max_iter, void (*a)(SK_BUFF *, void *))
{
    elem_t head_idx = {0, 0};
    struct element *elem = bpf_map_lookup_elem(map, &head_idx);
    if (!elem) {
        return -1;
    }
    if (elem->next_id.port == 0 && elem->next_id.instance == 0) {
               return 0;
    }
    elem_t next_id = elem->next_id;
    for (unsigned int i = 0; i < max_iter; i++) {
        struct element *elem = bpf_map_lookup_elem(map, &next_id);
        if (!elem) {
            break;
        }
        a(skb, &elem->entry);
        if (elem->next_id.port == 0 && elem->next_id.instance == 0) {
            break;
        }
        next_id = elem->next_id;
    }
    return 0;
}

static __always_inline
void do_clone(SK_BUFF *skb, void *data)
{
    struct clone_session_entry *entry = (struct clone_session_entry *) data;
    bpf_clone_redirect(skb, entry->egress_port, 0);
}

static __always_inline
int do_packet_clones(SK_BUFF * skb, void * map, __u32 session_id, PSA_PacketPath_t new_pkt_path, __u8 caller_id)
{
    struct psa_global_metadata * meta = (struct psa_global_metadata *) skb->cb;
    void * inner_map;
    inner_map = bpf_map_lookup_elem(map, &session_id);
    if (inner_map != NULL) {
        PSA_PacketPath_t original_pkt_path = meta->packet_path;
        meta->packet_path = new_pkt_path;
        if (do_for_each(skb, inner_map, CLONE_MAX_CLONES, &do_clone) < 0) {
            return -1;
        }
        meta->packet_path = original_pkt_path;
    } else {
    }
    return 0;
 }

static __always_inline
enum PSA_MeterColor_t meter_execute(struct meter_value *value, void *lock, u32 *packet_len, u64 *time_ns) {
    if (value != NULL && value->pir_period != 0) {
        u64 delta_p, delta_c;
        u64 n_periods_p, n_periods_c, tokens_pbs, tokens_cbs;
        bpf_spin_lock(lock);
        delta_p = *time_ns > value->time_p ? *time_ns - value->time_p : 0;
        delta_c = *time_ns > value->time_c ? *time_ns - value->time_c : 0;

        n_periods_p = delta_p / value->pir_period;
        n_periods_c = delta_c / value->cir_period;

        value->time_p += n_periods_p * value->pir_period;
        value->time_c += n_periods_c * value->cir_period;

        tokens_pbs = value->pbs_left + n_periods_p * value->pir_unit_per_period;
        if (tokens_pbs > value->pbs) {
            tokens_pbs = value->pbs;
        }
        tokens_cbs = value->cbs_left + n_periods_c * value->cir_unit_per_period;
        if (tokens_cbs > value->cbs) {
            tokens_cbs = value->cbs;
        }

        if (*packet_len > tokens_pbs) {
            value->pbs_left = tokens_pbs;
            value->cbs_left = tokens_cbs;
            bpf_spin_unlock(lock);
            return RED;
        }

        if (*packet_len > tokens_cbs) {
            value->pbs_left = tokens_pbs - *packet_len;
            value->cbs_left = tokens_cbs;
            bpf_spin_unlock(lock);
            return YELLOW;
        }

        value->pbs_left = tokens_pbs - *packet_len;
        value->cbs_left = tokens_cbs - *packet_len;
        bpf_spin_unlock(lock);
        return GREEN;
    } else {
        // From P4Runtime spec. No value - return default GREEN.
        return GREEN;
    }
}

static __always_inline
enum PSA_MeterColor_t meter_execute_color_aware(struct meter_value *value, void *lock, u32 *packet_len, u64 *time_ns, enum PSA_MeterColor_t color) {
    if (value != NULL && value->pir_period != 0) {
        u64 delta_p, delta_c;
        u64 n_periods_p, n_periods_c, tokens_pbs, tokens_cbs;
        bpf_spin_lock(lock);
        delta_p = *time_ns > value->time_p ? *time_ns - value->time_p : 0;
        delta_c = *time_ns > value->time_c ? *time_ns - value->time_c : 0;

        n_periods_p = delta_p / value->pir_period;
        n_periods_c = delta_c / value->cir_period;

        value->time_p += n_periods_p * value->pir_period;
        value->time_c += n_periods_c * value->cir_period;

        tokens_pbs = value->pbs_left + n_periods_p * value->pir_unit_per_period;
        if (tokens_pbs > value->pbs) {
            tokens_pbs = value->pbs;
        }
        tokens_cbs = value->cbs_left + n_periods_c * value->cir_unit_per_period;
        if (tokens_cbs > value->cbs) {
            tokens_cbs = value->cbs;
        }

        if ((color == RED) || (*packet_len > tokens_pbs)) {
            value->pbs_left = tokens_pbs;
            value->cbs_left = tokens_cbs;
            bpf_spin_unlock(lock);
            return RED;
        }

        if ((color == YELLOW) || (*packet_len > tokens_cbs)) {
            value->pbs_left = tokens_pbs - *packet_len;
            value->cbs_left = tokens_cbs;
            bpf_spin_unlock(lock);
            return YELLOW;
        }

        value->pbs_left = tokens_pbs - *packet_len;
        value->cbs_left = tokens_cbs - *packet_len;
        bpf_spin_unlock(lock);
        return GREEN;
    } else {
        // From P4Runtime spec. No value - return default GREEN.
        return GREEN;
    }
}

static __always_inline
enum PSA_MeterColor_t meter_execute_bytes_value(void *value, void *lock, u32 *packet_len, u64 *time_ns) {
    return meter_execute(value, lock, packet_len, time_ns);
}

static __always_inline
enum PSA_MeterColor_t meter_execute_bytes(void *map, u32 *packet_len, void *key, u64 *time_ns) {
    struct meter_value *value = BPF_MAP_LOOKUP_ELEM(*map, key);
    return meter_execute_bytes_value(value, ((void *)value) + sizeof(struct meter_value), packet_len, time_ns);
}

static __always_inline
enum PSA_MeterColor_t meter_execute_packets_value(void *value, void *lock, u64 *time_ns) {
    u32 len = 1;
    return meter_execute(value, lock, &len, time_ns);
}

static __always_inline
enum PSA_MeterColor_t meter_execute_packets(void *map, void *key, u64 *time_ns) {
    struct meter_value *value = BPF_MAP_LOOKUP_ELEM(*map, key);
    return meter_execute_packets_value(value, ((void *)value) + sizeof(struct meter_value), time_ns);
}
static __always_inline
enum PSA_MeterColor_t meter_execute_bytes_value_color_aware(void *value, void *lock, u32 *packet_len, u64 *time_ns, enum PSA_MeterColor_t color) {
    return meter_execute_color_aware(value, lock, packet_len, time_ns, color);
}

static __always_inline
enum PSA_MeterColor_t meter_execute_bytes_color_aware(void *map, u32 *packet_len, void *key, u64 *time_ns, enum PSA_MeterColor_t color) {
    struct meter_value *value = BPF_MAP_LOOKUP_ELEM(*map, key);
    return meter_execute_bytes_value_color_aware(value, ((void *)value) + sizeof(struct meter_value), packet_len, time_ns, color);
}

static __always_inline
enum PSA_MeterColor_t meter_execute_packets_value_color_aware(void *value, void *lock, u64 *time_ns, enum PSA_MeterColor_t color) {
    u32 len = 1;
    return meter_execute_color_aware(value, lock, &len, time_ns, color);
}

static __always_inline
enum PSA_MeterColor_t meter_execute_packets_color_aware(void *map, void *key, u64 *time_ns, enum PSA_MeterColor_t color) {
    struct meter_value *value = BPF_MAP_LOOKUP_ELEM(*map, key);
    return meter_execute_packets_value_color_aware(value, ((void *)value) + sizeof(struct meter_value), time_ns, color);
}


static __always_inline
void add_prefix_and_entries(__u32 nr_entries,
            __u32 tuple_id,
            void *tuples_map,
            void *prefixes_map,
            void *key_mask,
            void *value_mask,
            void *keysPtrs[],
            void *valuesPtrs[]) {
    int ret = bpf_map_update_elem(prefixes_map, key_mask, value_mask, BPF_ANY);
    if (ret) {
        return;
    }
    if (nr_entries == 0) {
        return;
    }
    struct bpf_elf_map *tuple = bpf_map_lookup_elem(tuples_map, &tuple_id);
    if (tuple) {
        for (__u32 i = 0; i < nr_entries; i++) {
            int ret = bpf_map_update_elem(tuple, keysPtrs[i], valuesPtrs[i], BPF_ANY);
            if (ret) {
                return;
            } else {
            }
        }
    } else {
        return;
    }
}

SEC("xdp/map-initializer")
int map_initializer() {
    u32 ebpf_zero = 0;

    u32 lookup_tbl_key = 0;
    struct lookup_tbl_val* lookup_tbl_value = BPF_MAP_LOOKUP_ELEM(crc_lookup_tbl, &lookup_tbl_key);
    if (lookup_tbl_value != NULL){
        for (u16 i = 0; i <= 255; i++){
            u32 crc = i;
            for (u16 j = 0; j < 8; j++){
                crc = (crc >> 1) ^ ((crc & 1) * 3988292384);
            }
            lookup_tbl_value->table[i] = crc;
        }
        for (u16 i = 0; i <= 255; i++){
            lookup_tbl_value->table[256+i] = (lookup_tbl_value->table[0+i] >> 8) ^ lookup_tbl_value->table[(lookup_tbl_value->table[0+i] & 0xFF)];
            lookup_tbl_value->table[512+i] = (lookup_tbl_value->table[256+i] >> 8) ^ lookup_tbl_value->table[(lookup_tbl_value->table[256+i] & 0xFF)];
            lookup_tbl_value->table[768+i] = (lookup_tbl_value->table[512+i] >> 8) ^ lookup_tbl_value->table[(lookup_tbl_value->table[512+i] & 0xFF)];
            lookup_tbl_value->table[1024+i] = (lookup_tbl_value->table[768+i] >> 8) ^ lookup_tbl_value->table[(lookup_tbl_value->table[768+i] & 0xFF)];
            lookup_tbl_value->table[1280+i] = (lookup_tbl_value->table[1024+i] >> 8) ^ lookup_tbl_value->table[(lookup_tbl_value->table[1024+i] & 0xFF)];
            lookup_tbl_value->table[1536+i] = (lookup_tbl_value->table[1280+i] >> 8) ^ lookup_tbl_value->table[(lookup_tbl_value->table[1280+i] & 0xFF)];
            lookup_tbl_value->table[1792+i] = (lookup_tbl_value->table[1536+i] >> 8) ^ lookup_tbl_value->table[(lookup_tbl_value->table[1536+i] & 0xFF)];
        }
    }
    return 0;
}
static __always_inline int process(struct xdp_md *skb, struct headers *parsed_hdr, struct psa_ingress_output_metadata_t *ostd, struct psa_global_metadata *compiler_meta__, struct empty_t *resubmit_meta)
{
    ParserError_t ebpf_errorCode = NoError;
    void* pkt = ((void*)(long)skb->data);
    u8* hdr_start = pkt;
    void* ebpf_packetEnd = ((void*)(long)skb->data_end);
    u32 ebpf_zero = 0;
    u32 ebpf_one = 1;
    unsigned char ebpf_byte;
    u32 pkt_len = skb->data_end - skb->data;
    u64 tstamp = bpf_ktime_get_ns();
    u32 ebpf_input_port = skb->ingress_ifindex;
    if (ebpf_input_port == PSA_PORT_RECIRCULATE) {
        ebpf_input_port = P4C_PSA_PORT_RECIRCULATE;
    }

    struct metadata *user_meta;
    struct hdr_md *hdrMd;

    hdrMd = BPF_MAP_LOOKUP_ELEM(hdr_md_cpumap, &ebpf_zero);
    if (!hdrMd)
        return XDP_DROP;
    __builtin_memset(hdrMd, 0, sizeof(struct hdr_md));

    parsed_hdr = &(hdrMd->cpumap_hdr);
    user_meta = &(hdrMd->cpumap_usermeta);
    {
        struct psa_ingress_parser_input_metadata_t istd = {
            .ingress_port = ebpf_input_port,
            .packet_path = compiler_meta__->packet_path,
        };
        goto start;
        parse_ipv4: {
/* extract(parsed_hdr->ipv4) */
            if ((u8*)ebpf_packetEnd < hdr_start + 20) {
                ebpf_errorCode = PacketTooShort;
                goto reject;
            }

            parsed_hdr->ipv4.version = (u8)((load_byte(hdr_start, BYTES(0)) >> 4) & EBPF_MASK(u8, 4));
            parsed_hdr->ipv4.ihl = (u8)((load_byte(hdr_start, BYTES(4))) & EBPF_MASK(u8, 4));
            parsed_hdr->ipv4.diffserv = (u8)((load_byte(hdr_start, BYTES(8))));
            parsed_hdr->ipv4.totalLen = (u16)((load_half(hdr_start, BYTES(16))));
            parsed_hdr->ipv4.identification = (u16)((load_half(hdr_start, BYTES(32))));
            parsed_hdr->ipv4.flags = (u8)((load_byte(hdr_start, BYTES(48)) >> 5) & EBPF_MASK(u8, 3));
            parsed_hdr->ipv4.fragOffset = (u16)((load_half(hdr_start, BYTES(51))) & EBPF_MASK(u16, 13));
            parsed_hdr->ipv4.ttl = (u8)((load_byte(hdr_start, BYTES(64))));
            parsed_hdr->ipv4.protocol = (u8)((load_byte(hdr_start, BYTES(72))));
            parsed_hdr->ipv4.hdrChecksum = (u16)((load_half(hdr_start, BYTES(80))));
            parsed_hdr->ipv4.srcAddr = (u32)((load_word(hdr_start, BYTES(96))));
            parsed_hdr->ipv4.dstAddr = (u32)((load_word(hdr_start, BYTES(128))));

            parsed_hdr->ipv4.ebpf_valid = 1;
            hdr_start += BYTES(160);

;
             goto accept;
        }
        start: {
/* extract(parsed_hdr->ethernet) */
            if ((u8*)ebpf_packetEnd < hdr_start + 14) {
                ebpf_errorCode = PacketTooShort;
                goto reject;
            }

            parsed_hdr->ethernet.dstAddr = (u64)((load_dword(hdr_start, BYTES(0)) >> 16) & EBPF_MASK(u64, 48));
            parsed_hdr->ethernet.srcAddr = (u64)((load_dword(hdr_start, BYTES(48)) >> 16) & EBPF_MASK(u64, 48));
            parsed_hdr->ethernet.etherType = (u16)((load_half(hdr_start, BYTES(96))));

            parsed_hdr->ethernet.ebpf_valid = 1;
            hdr_start += BYTES(112);

;
            u16 select_0;
                        select_0 = parsed_hdr->ethernet.etherType;
            if (select_0 == 0x800)goto parse_ipv4;
            if ((select_0 & 0x0) == (0x0 & 0x0))goto accept;
            else goto reject;
        }

        reject: {
            if (ebpf_errorCode == 0) {
                return XDP_ABORTED;
            }
            goto accept;
        }

    }

    accept: {
        struct psa_ingress_input_metadata_t istd = {
            .ingress_port = ebpf_input_port,
            .packet_path = compiler_meta__->packet_path,
            .parser_error = ebpf_errorCode,
    };
        istd.ingress_timestamp = tstamp;
        u8 hit;
        u32 color1_0 = 0;
        struct psa_ingress_output_metadata_t *meta_0;
        u32 egress_port_0;
        struct psa_ingress_output_metadata_t *meta_1;
        {
                        color1_0 = /* meter1_0.execute(0) */
meter_execute_bytes(&ingress_meter1, &pkt_len, &(u32){0}, &tstamp);
            if (color1_0 != 0) {
/* send_to_port_0() */
{
                                        meta_0 = ostd;
                                                            egress_port_0 = 5;
                                                            meta_0->drop = false;
                                                            meta_0->multicast_group = 0;
                                                            meta_0->egress_port = egress_port_0;
                                                            ostd = meta_0;
                };            }

            else {
/* ingress_drop_0() */
{
                                        meta_1 = ostd;
                                                            meta_1->drop = true;
                                                            ostd = meta_1;
                };            }

        }
    }
    {
{
;
            ;
        }

        if (ostd->clone || ostd->multicast_group != 0) {
            struct xdp2tc_metadata xdp2tc_md = {};
            xdp2tc_md.headers = *parsed_hdr;
            xdp2tc_md.ostd = *ostd;
            xdp2tc_md.packetOffsetInBits = 8 * PTR_DIFF_BYTES(hdr_start, pkt);
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    if ((void *)((struct ethhdr *) eth + 1) > data_end) {
        return XDP_ABORTED;
    }
    xdp2tc_md.base.pkt_ether_type = eth->h_proto;
    xdp2tc_md.base.pass_to_kernel = 0;
    eth->h_proto = bpf_htons(0x0800);
            int ret = bpf_xdp_adjust_head(skb, -(int)sizeof(struct xdp2tc_metadata));
            if (ret) {
                return XDP_ABORTED;
            }
    data = (void *)(long)skb->data;
    data_end = (void *)(long)skb->data_end;
    if (((char *) data + 14 + sizeof(struct xdp2tc_metadata)) > (char *) data_end) {
        return XDP_ABORTED;
    }
            __builtin_memmove(data, data + sizeof(struct xdp2tc_metadata), 14);
            __builtin_memcpy(data + 14, &xdp2tc_md, sizeof(struct xdp2tc_metadata));
            return XDP_PASS;
        }
        if (ostd->drop) {
            return XDP_ABORTED;
        }
        if (ostd->resubmit) {
            compiler_meta__->packet_path = RESUBMIT;
            return -1;
        }
        int outHeaderLength = 0;
        if (parsed_hdr->ethernet.ebpf_valid) {
            outHeaderLength += 112;
        }
        if (parsed_hdr->ipv4.ebpf_valid) {
            outHeaderLength += 160;
        }

        long outHeaderOffset = BYTES(outHeaderLength) - (hdr_start - (u8*)pkt);
        if (outHeaderOffset != 0) {
            int returnCode = 0;
            returnCode = bpf_xdp_adjust_head(skb, -outHeaderOffset);
            if (returnCode) {
                return XDP_ABORTED;
            }
        }
        pkt = ((void*)(long)skb->data);
        hdr_start = pkt;
        ebpf_packetEnd = ((void*)(long)skb->data_end);
        if (parsed_hdr->ethernet.ebpf_valid) {
            if ((u8*)ebpf_packetEnd < hdr_start + BYTES(112)) {
                return XDP_ABORTED;
            }
            
            parsed_hdr->ethernet.dstAddr = htonll(parsed_hdr->ethernet.dstAddr << 16);
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[0];
            write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[1];
            write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[2];
            write_byte(hdr_start, BYTES(0) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[3];
            write_byte(hdr_start, BYTES(0) + 3, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[4];
            write_byte(hdr_start, BYTES(0) + 4, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[5];
            write_byte(hdr_start, BYTES(0) + 5, (ebpf_byte));

            parsed_hdr->ethernet.srcAddr = htonll(parsed_hdr->ethernet.srcAddr << 16);
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[0];
            write_byte(hdr_start, BYTES(48) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[1];
            write_byte(hdr_start, BYTES(48) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[2];
            write_byte(hdr_start, BYTES(48) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[3];
            write_byte(hdr_start, BYTES(48) + 3, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[4];
            write_byte(hdr_start, BYTES(48) + 4, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[5];
            write_byte(hdr_start, BYTES(48) + 5, (ebpf_byte));

            parsed_hdr->ethernet.etherType = bpf_htons(parsed_hdr->ethernet.etherType);
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.etherType))[0];
            write_byte(hdr_start, BYTES(96) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.etherType))[1];
            write_byte(hdr_start, BYTES(96) + 1, (ebpf_byte));

            hdr_start += BYTES(112);
        }
        if (parsed_hdr->ipv4.ebpf_valid) {
            if ((u8*)ebpf_packetEnd < hdr_start + BYTES(160)) {
                return XDP_ABORTED;
            }
            
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.version))[0];
            write_partial_ex(hdr_start + BYTES(0) + 0, 4, 4, (ebpf_byte >> 0));

            ebpf_byte = ((char*)(&parsed_hdr->ipv4.ihl))[0];
            write_partial_ex(hdr_start + BYTES(4) + 0, 4, 0, (ebpf_byte >> 0));

            ebpf_byte = ((char*)(&parsed_hdr->ipv4.diffserv))[0];
            write_byte(hdr_start, BYTES(8) + 0, (ebpf_byte));

            parsed_hdr->ipv4.totalLen = bpf_htons(parsed_hdr->ipv4.totalLen);
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.totalLen))[0];
            write_byte(hdr_start, BYTES(16) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.totalLen))[1];
            write_byte(hdr_start, BYTES(16) + 1, (ebpf_byte));

            parsed_hdr->ipv4.identification = bpf_htons(parsed_hdr->ipv4.identification);
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.identification))[0];
            write_byte(hdr_start, BYTES(32) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.identification))[1];
            write_byte(hdr_start, BYTES(32) + 1, (ebpf_byte));

            ebpf_byte = ((char*)(&parsed_hdr->ipv4.flags))[0];
            write_partial_ex(hdr_start + BYTES(48) + 0, 3, 5, (ebpf_byte >> 0));

            parsed_hdr->ipv4.fragOffset = bpf_htons(parsed_hdr->ipv4.fragOffset << 3);
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.fragOffset))[0];
            write_partial_ex(hdr_start + BYTES(51) + 0, 5, 0, (ebpf_byte >> 3));
            write_partial_ex(hdr_start + BYTES(51) + 0 + 1, 3, 5, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.fragOffset))[1];
            write_partial_ex(hdr_start + BYTES(51) + 1, 5, 0, (ebpf_byte >> 3));

            ebpf_byte = ((char*)(&parsed_hdr->ipv4.ttl))[0];
            write_byte(hdr_start, BYTES(64) + 0, (ebpf_byte));

            ebpf_byte = ((char*)(&parsed_hdr->ipv4.protocol))[0];
            write_byte(hdr_start, BYTES(72) + 0, (ebpf_byte));

            parsed_hdr->ipv4.hdrChecksum = bpf_htons(parsed_hdr->ipv4.hdrChecksum);
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.hdrChecksum))[0];
            write_byte(hdr_start, BYTES(80) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.hdrChecksum))[1];
            write_byte(hdr_start, BYTES(80) + 1, (ebpf_byte));

            parsed_hdr->ipv4.srcAddr = htonl(parsed_hdr->ipv4.srcAddr);
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.srcAddr))[0];
            write_byte(hdr_start, BYTES(96) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.srcAddr))[1];
            write_byte(hdr_start, BYTES(96) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.srcAddr))[2];
            write_byte(hdr_start, BYTES(96) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.srcAddr))[3];
            write_byte(hdr_start, BYTES(96) + 3, (ebpf_byte));

            parsed_hdr->ipv4.dstAddr = htonl(parsed_hdr->ipv4.dstAddr);
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.dstAddr))[0];
            write_byte(hdr_start, BYTES(128) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.dstAddr))[1];
            write_byte(hdr_start, BYTES(128) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.dstAddr))[2];
            write_byte(hdr_start, BYTES(128) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.dstAddr))[3];
            write_byte(hdr_start, BYTES(128) + 3, (ebpf_byte));

            hdr_start += BYTES(160);
        }

    }
    return -1;
}
SEC("xdp_ingress/xdp-ingress")
int xdp_ingress_func(struct xdp_md *skb) {
    struct psa_global_metadata instance = {};
    struct psa_global_metadata *compiler_meta__ = &instance;
    compiler_meta__->packet_path = NORMAL;
    struct psa_ingress_output_metadata_t ostd = {
            .drop = true,
    };

    struct empty_t resubmit_meta;
    struct hdr_md *hdrMd;
    struct headers *parsed_hdr;
    int ret = -1;
    #pragma clang loop unroll(disable)
    for (int i = 0; i < 4; i++) {
        ostd.resubmit = 0;
        ret = process(skb, (struct headers *) parsed_hdr, &ostd, compiler_meta__, &resubmit_meta);
        if (ostd.drop == 1 || ostd.resubmit == 0) {
            break;
        }
    }
    if (ret != -1) {
        return ret;
    }
    if (!ostd.drop && ostd.egress_port == 0 && !ostd.resubmit) {
        void *data = (void *)(long)skb->data;
        void *data_end = (void *)(long)skb->data_end;
        if (data + sizeof(struct ethhdr) > data_end) {
            return XDP_ABORTED;
        }
        struct ethhdr eth = *(struct ethhdr *)data;
        struct xdp2tc_base base = {
            .pkt_ether_type = eth.h_proto,
            .pass_to_kernel = 1,
        };
        eth.h_proto = bpf_htons(0x0800);
        if (bpf_xdp_adjust_head(skb, -(int)sizeof(struct xdp2tc_base))) {
            return XDP_ABORTED;
        }
        data = (void *)(long)skb->data;
        data_end = (void *)(long)skb->data_end;
        if (data + sizeof(struct ethhdr) + sizeof(struct xdp2tc_base) > data_end) {
            return XDP_ABORTED;
        }
        *(struct xdp2tc_base *)(data + sizeof(struct ethhdr)) = base;
        *(struct ethhdr *)data = eth;
        return XDP_PASS;
    }
    return bpf_redirect_map(&tx_port, ostd.egress_port%DEVMAP_SIZE, 0);
}

SEC("xdp_devmap/xdp-egress")
int xdp_egress_func(struct xdp_md *skb) {
    struct psa_global_metadata instance = {};
    struct psa_global_metadata *compiler_meta__ = &instance;
    compiler_meta__->packet_path = NORMAL_UNICAST;
    ParserError_t ebpf_errorCode = NoError;
    void* pkt = ((void*)(long)skb->data);
    u8* hdr_start = pkt;
    void* ebpf_packetEnd = ((void*)(long)skb->data_end);
    u32 ebpf_zero = 0;
    u32 ebpf_one = 1;
    unsigned char ebpf_byte;
    u32 pkt_len = skb->data_end - skb->data;
    u32 ebpf_input_port = skb->egress_ifindex;
    if (ebpf_input_port == PSA_PORT_RECIRCULATE) {
        ebpf_input_port = P4C_PSA_PORT_RECIRCULATE;
    }
    struct metadata *user_meta;

    struct hdr_md *hdrMd;
    struct headers *parsed_hdr;
    hdrMd = BPF_MAP_LOOKUP_ELEM(hdr_md_cpumap, &ebpf_one);
    if (!hdrMd)
        return XDP_DROP;
    __builtin_memset(hdrMd, 0, sizeof(struct hdr_md));

    parsed_hdr = &(hdrMd->cpumap_hdr);
    user_meta = &(hdrMd->cpumap_usermeta);
    struct psa_egress_output_metadata_t ostd = {
       .clone = false,
            .drop = false,
        };

    struct psa_egress_input_metadata_t istd = {
            .class_of_service = 0,
            .egress_port = ebpf_input_port,
            .packet_path = 0,
            .instance = 0,
            .parser_error = ebpf_errorCode,
        };
    {
        struct psa_egress_parser_input_metadata_t istd = {
            .egress_port = ebpf_input_port,
            .packet_path = compiler_meta__->packet_path,
        };
        goto start;
        parse_ipv4: {
/* extract(parsed_hdr->ipv4) */
            if ((u8*)ebpf_packetEnd < hdr_start + 20) {
                ebpf_errorCode = PacketTooShort;
                goto reject;
            }

            parsed_hdr->ipv4.version = (u8)((load_byte(hdr_start, BYTES(0)) >> 4) & EBPF_MASK(u8, 4));
            parsed_hdr->ipv4.ihl = (u8)((load_byte(hdr_start, BYTES(4))) & EBPF_MASK(u8, 4));
            parsed_hdr->ipv4.diffserv = (u8)((load_byte(hdr_start, BYTES(8))));
            parsed_hdr->ipv4.totalLen = (u16)((load_half(hdr_start, BYTES(16))));
            parsed_hdr->ipv4.identification = (u16)((load_half(hdr_start, BYTES(32))));
            parsed_hdr->ipv4.flags = (u8)((load_byte(hdr_start, BYTES(48)) >> 5) & EBPF_MASK(u8, 3));
            parsed_hdr->ipv4.fragOffset = (u16)((load_half(hdr_start, BYTES(51))) & EBPF_MASK(u16, 13));
            parsed_hdr->ipv4.ttl = (u8)((load_byte(hdr_start, BYTES(64))));
            parsed_hdr->ipv4.protocol = (u8)((load_byte(hdr_start, BYTES(72))));
            parsed_hdr->ipv4.hdrChecksum = (u16)((load_half(hdr_start, BYTES(80))));
            parsed_hdr->ipv4.srcAddr = (u32)((load_word(hdr_start, BYTES(96))));
            parsed_hdr->ipv4.dstAddr = (u32)((load_word(hdr_start, BYTES(128))));

            parsed_hdr->ipv4.ebpf_valid = 1;
            hdr_start += BYTES(160);

;
             goto accept;
        }
        start: {
/* extract(parsed_hdr->ethernet) */
            if ((u8*)ebpf_packetEnd < hdr_start + 14) {
                ebpf_errorCode = PacketTooShort;
                goto reject;
            }

            parsed_hdr->ethernet.dstAddr = (u64)((load_dword(hdr_start, BYTES(0)) >> 16) & EBPF_MASK(u64, 48));
            parsed_hdr->ethernet.srcAddr = (u64)((load_dword(hdr_start, BYTES(48)) >> 16) & EBPF_MASK(u64, 48));
            parsed_hdr->ethernet.etherType = (u16)((load_half(hdr_start, BYTES(96))));

            parsed_hdr->ethernet.ebpf_valid = 1;
            hdr_start += BYTES(112);

;
            u16 select_1;
                        select_1 = parsed_hdr->ethernet.etherType;
            if (select_1 == 0x800)goto parse_ipv4;
            if ((select_1 & 0x0) == (0x0 & 0x0))goto accept;
            else goto reject;
        }

        reject: {
            if (ebpf_errorCode == 0) {
                return XDP_ABORTED;
            }
            goto accept;
        }

    }
    accept:
    istd.parser_error = ebpf_errorCode;

    {

        u8 hit_0;
        {
        }
    }
    {
{
;
            ;
        }

        if (ostd.drop) {
            return XDP_ABORTED;
        }
        int outHeaderLength = 0;
        if (parsed_hdr->ethernet.ebpf_valid) {
            outHeaderLength += 112;
        }
        if (parsed_hdr->ipv4.ebpf_valid) {
            outHeaderLength += 160;
        }

        long outHeaderOffset = BYTES(outHeaderLength) - (hdr_start - (u8*)pkt);
        if (outHeaderOffset != 0) {
            int returnCode = 0;
            returnCode = bpf_xdp_adjust_head(skb, -outHeaderOffset);
            if (returnCode) {
                return XDP_ABORTED;
            }
        }
        pkt = ((void*)(long)skb->data);
        hdr_start = pkt;
        ebpf_packetEnd = ((void*)(long)skb->data_end);
        if (parsed_hdr->ethernet.ebpf_valid) {
            if ((u8*)ebpf_packetEnd < hdr_start + BYTES(112)) {
                return XDP_ABORTED;
            }
            
            parsed_hdr->ethernet.dstAddr = htonll(parsed_hdr->ethernet.dstAddr << 16);
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[0];
            write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[1];
            write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[2];
            write_byte(hdr_start, BYTES(0) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[3];
            write_byte(hdr_start, BYTES(0) + 3, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[4];
            write_byte(hdr_start, BYTES(0) + 4, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[5];
            write_byte(hdr_start, BYTES(0) + 5, (ebpf_byte));

            parsed_hdr->ethernet.srcAddr = htonll(parsed_hdr->ethernet.srcAddr << 16);
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[0];
            write_byte(hdr_start, BYTES(48) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[1];
            write_byte(hdr_start, BYTES(48) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[2];
            write_byte(hdr_start, BYTES(48) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[3];
            write_byte(hdr_start, BYTES(48) + 3, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[4];
            write_byte(hdr_start, BYTES(48) + 4, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[5];
            write_byte(hdr_start, BYTES(48) + 5, (ebpf_byte));

            parsed_hdr->ethernet.etherType = bpf_htons(parsed_hdr->ethernet.etherType);
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.etherType))[0];
            write_byte(hdr_start, BYTES(96) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.etherType))[1];
            write_byte(hdr_start, BYTES(96) + 1, (ebpf_byte));

            hdr_start += BYTES(112);
        }
        if (parsed_hdr->ipv4.ebpf_valid) {
            if ((u8*)ebpf_packetEnd < hdr_start + BYTES(160)) {
                return XDP_ABORTED;
            }
            
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.version))[0];
            write_partial_ex(hdr_start + BYTES(0) + 0, 4, 4, (ebpf_byte >> 0));

            ebpf_byte = ((char*)(&parsed_hdr->ipv4.ihl))[0];
            write_partial_ex(hdr_start + BYTES(4) + 0, 4, 0, (ebpf_byte >> 0));

            ebpf_byte = ((char*)(&parsed_hdr->ipv4.diffserv))[0];
            write_byte(hdr_start, BYTES(8) + 0, (ebpf_byte));

            parsed_hdr->ipv4.totalLen = bpf_htons(parsed_hdr->ipv4.totalLen);
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.totalLen))[0];
            write_byte(hdr_start, BYTES(16) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.totalLen))[1];
            write_byte(hdr_start, BYTES(16) + 1, (ebpf_byte));

            parsed_hdr->ipv4.identification = bpf_htons(parsed_hdr->ipv4.identification);
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.identification))[0];
            write_byte(hdr_start, BYTES(32) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.identification))[1];
            write_byte(hdr_start, BYTES(32) + 1, (ebpf_byte));

            ebpf_byte = ((char*)(&parsed_hdr->ipv4.flags))[0];
            write_partial_ex(hdr_start + BYTES(48) + 0, 3, 5, (ebpf_byte >> 0));

            parsed_hdr->ipv4.fragOffset = bpf_htons(parsed_hdr->ipv4.fragOffset << 3);
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.fragOffset))[0];
            write_partial_ex(hdr_start + BYTES(51) + 0, 5, 0, (ebpf_byte >> 3));
            write_partial_ex(hdr_start + BYTES(51) + 0 + 1, 3, 5, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.fragOffset))[1];
            write_partial_ex(hdr_start + BYTES(51) + 1, 5, 0, (ebpf_byte >> 3));

            ebpf_byte = ((char*)(&parsed_hdr->ipv4.ttl))[0];
            write_byte(hdr_start, BYTES(64) + 0, (ebpf_byte));

            ebpf_byte = ((char*)(&parsed_hdr->ipv4.protocol))[0];
            write_byte(hdr_start, BYTES(72) + 0, (ebpf_byte));

            parsed_hdr->ipv4.hdrChecksum = bpf_htons(parsed_hdr->ipv4.hdrChecksum);
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.hdrChecksum))[0];
            write_byte(hdr_start, BYTES(80) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.hdrChecksum))[1];
            write_byte(hdr_start, BYTES(80) + 1, (ebpf_byte));

            parsed_hdr->ipv4.srcAddr = htonl(parsed_hdr->ipv4.srcAddr);
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.srcAddr))[0];
            write_byte(hdr_start, BYTES(96) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.srcAddr))[1];
            write_byte(hdr_start, BYTES(96) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.srcAddr))[2];
            write_byte(hdr_start, BYTES(96) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.srcAddr))[3];
            write_byte(hdr_start, BYTES(96) + 3, (ebpf_byte));

            parsed_hdr->ipv4.dstAddr = htonl(parsed_hdr->ipv4.dstAddr);
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.dstAddr))[0];
            write_byte(hdr_start, BYTES(128) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.dstAddr))[1];
            write_byte(hdr_start, BYTES(128) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.dstAddr))[2];
            write_byte(hdr_start, BYTES(128) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.dstAddr))[3];
            write_byte(hdr_start, BYTES(128) + 3, (ebpf_byte));

            hdr_start += BYTES(160);
        }

    }

    if (ostd.clone || ostd.drop) {
        return XDP_DROP;
    }

    return XDP_PASS;
}

SEC("xdp_redirect_dummy_sec")
int xdp_redirect_dummy(struct xdp_md *skb) {
    return XDP_PASS;
}

SEC("classifier/tc-ingress")
int tc_ingress_func(SK_BUFF *skb) {
    struct psa_global_metadata *compiler_meta__ = (struct psa_global_metadata *) skb->cb;
    if (compiler_meta__->mark != 153) {
        __builtin_memset(compiler_meta__, 0, sizeof(struct psa_global_metadata));
    }
    if (compiler_meta__->pass_to_kernel) return TC_ACT_OK;
    compiler_meta__->mark = 153;
    ParserError_t ebpf_errorCode = NoError;
    void* pkt = ((void*)(long)skb->data);
    u8* hdr_start = pkt;
    void* ebpf_packetEnd = ((void*)(long)skb->data_end);
    u32 ebpf_zero = 0;
    u32 ebpf_one = 1;
    unsigned char ebpf_byte;
    u32 pkt_len = skb->len;
    u64 tstamp = bpf_ktime_get_ns();
    u32 ebpf_input_port = skb->ifindex;
    if (ebpf_input_port == PSA_PORT_RECIRCULATE) {
        ebpf_input_port = P4C_PSA_PORT_RECIRCULATE;
    }
        void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    if (data + sizeof(struct ethhdr) + sizeof(struct xdp2tc_base) > data_end) {
        return TC_ACT_SHOT;
    }
    struct xdp2tc_base *xdp2tc_base = data + sizeof(struct ethhdr);
    if (xdp2tc_base->pass_to_kernel) {
        __u16 pkt_ether_type = xdp2tc_base->pkt_ether_type;
        ((struct ethhdr *)data)->h_proto = pkt_ether_type;
        if (bpf_skb_adjust_room(skb, -(int)sizeof(struct xdp2tc_base), 1, 0)) {
            return TC_ACT_SHOT;
        }
        compiler_meta__->pass_to_kernel = true;
        if (pkt_ether_type == skb->protocol && skb->pkt_type == 0) return TC_ACT_OK;
        return bpf_redirect(skb->ifindex, BPF_F_INGRESS);
    }
    if (((char *) data + sizeof(struct ethhdr) + sizeof(struct xdp2tc_metadata)) > (char *) data_end) {
        return TC_ACT_SHOT;
    }
    struct xdp2tc_metadata xdp2tc_md = {};
    bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &xdp2tc_md, sizeof(struct xdp2tc_metadata));
        __u16 *ether_type = (__u16 *) ((void *) (long)skb->data + 12);
    if ((void *) ((__u16 *) ether_type + 1) >     (void *) (long) skb->data_end) {
        return TC_ACT_SHOT;
    }
    *ether_type = xdp2tc_md.base.pkt_ether_type;
    struct psa_ingress_output_metadata_t ostd = xdp2tc_md.ostd;
        struct headers *parsed_hdr;
    parsed_hdr = &(xdp2tc_md.headers);
    hdr_start = (u8*)pkt + BYTES(xdp2tc_md.packetOffsetInBits);
    int ret = bpf_skb_adjust_room(skb, -(int)sizeof(struct xdp2tc_metadata), 1, 0);
    if (ret) {
        return XDP_ABORTED;
    }
    
    if (ostd.clone) {
        do_packet_clones(skb, &clone_session_tbl, ostd.clone_session_id, CLONE_I2E, 1);
    }
    int outHeaderLength = 0;
    if (parsed_hdr->ethernet.ebpf_valid) {
        outHeaderLength += 112;
    }
    if (parsed_hdr->ipv4.ebpf_valid) {
        outHeaderLength += 160;
    }

    long outHeaderOffset = BYTES(outHeaderLength) - (hdr_start - (u8*)pkt);
    if (outHeaderOffset != 0) {
        int returnCode = 0;
        returnCode = bpf_skb_adjust_room(skb, outHeaderOffset, 1, 0);
        if (returnCode) {
            return XDP_ABORTED;
        }
    }
    pkt = ((void*)(long)skb->data);
    hdr_start = pkt;
    ebpf_packetEnd = ((void*)(long)skb->data_end);
    if (parsed_hdr->ethernet.ebpf_valid) {
        if ((u8*)ebpf_packetEnd < hdr_start + BYTES(112)) {
            return XDP_ABORTED;
        }
        
        parsed_hdr->ethernet.dstAddr = htonll(parsed_hdr->ethernet.dstAddr << 16);
        ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[0];
        write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[1];
        write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[2];
        write_byte(hdr_start, BYTES(0) + 2, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[3];
        write_byte(hdr_start, BYTES(0) + 3, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[4];
        write_byte(hdr_start, BYTES(0) + 4, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[5];
        write_byte(hdr_start, BYTES(0) + 5, (ebpf_byte));

        parsed_hdr->ethernet.srcAddr = htonll(parsed_hdr->ethernet.srcAddr << 16);
        ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[0];
        write_byte(hdr_start, BYTES(48) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[1];
        write_byte(hdr_start, BYTES(48) + 1, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[2];
        write_byte(hdr_start, BYTES(48) + 2, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[3];
        write_byte(hdr_start, BYTES(48) + 3, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[4];
        write_byte(hdr_start, BYTES(48) + 4, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[5];
        write_byte(hdr_start, BYTES(48) + 5, (ebpf_byte));

        parsed_hdr->ethernet.etherType = bpf_htons(parsed_hdr->ethernet.etherType);
        ebpf_byte = ((char*)(&parsed_hdr->ethernet.etherType))[0];
        write_byte(hdr_start, BYTES(96) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ethernet.etherType))[1];
        write_byte(hdr_start, BYTES(96) + 1, (ebpf_byte));

        hdr_start += BYTES(112);
    }
    if (parsed_hdr->ipv4.ebpf_valid) {
        if ((u8*)ebpf_packetEnd < hdr_start + BYTES(160)) {
            return XDP_ABORTED;
        }
        
        ebpf_byte = ((char*)(&parsed_hdr->ipv4.version))[0];
        write_partial_ex(hdr_start + BYTES(0) + 0, 4, 4, (ebpf_byte >> 0));

        ebpf_byte = ((char*)(&parsed_hdr->ipv4.ihl))[0];
        write_partial_ex(hdr_start + BYTES(4) + 0, 4, 0, (ebpf_byte >> 0));

        ebpf_byte = ((char*)(&parsed_hdr->ipv4.diffserv))[0];
        write_byte(hdr_start, BYTES(8) + 0, (ebpf_byte));

        parsed_hdr->ipv4.totalLen = bpf_htons(parsed_hdr->ipv4.totalLen);
        ebpf_byte = ((char*)(&parsed_hdr->ipv4.totalLen))[0];
        write_byte(hdr_start, BYTES(16) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ipv4.totalLen))[1];
        write_byte(hdr_start, BYTES(16) + 1, (ebpf_byte));

        parsed_hdr->ipv4.identification = bpf_htons(parsed_hdr->ipv4.identification);
        ebpf_byte = ((char*)(&parsed_hdr->ipv4.identification))[0];
        write_byte(hdr_start, BYTES(32) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ipv4.identification))[1];
        write_byte(hdr_start, BYTES(32) + 1, (ebpf_byte));

        ebpf_byte = ((char*)(&parsed_hdr->ipv4.flags))[0];
        write_partial_ex(hdr_start + BYTES(48) + 0, 3, 5, (ebpf_byte >> 0));

        parsed_hdr->ipv4.fragOffset = bpf_htons(parsed_hdr->ipv4.fragOffset << 3);
        ebpf_byte = ((char*)(&parsed_hdr->ipv4.fragOffset))[0];
        write_partial_ex(hdr_start + BYTES(51) + 0, 5, 0, (ebpf_byte >> 3));
        write_partial_ex(hdr_start + BYTES(51) + 0 + 1, 3, 5, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ipv4.fragOffset))[1];
        write_partial_ex(hdr_start + BYTES(51) + 1, 5, 0, (ebpf_byte >> 3));

        ebpf_byte = ((char*)(&parsed_hdr->ipv4.ttl))[0];
        write_byte(hdr_start, BYTES(64) + 0, (ebpf_byte));

        ebpf_byte = ((char*)(&parsed_hdr->ipv4.protocol))[0];
        write_byte(hdr_start, BYTES(72) + 0, (ebpf_byte));

        parsed_hdr->ipv4.hdrChecksum = bpf_htons(parsed_hdr->ipv4.hdrChecksum);
        ebpf_byte = ((char*)(&parsed_hdr->ipv4.hdrChecksum))[0];
        write_byte(hdr_start, BYTES(80) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ipv4.hdrChecksum))[1];
        write_byte(hdr_start, BYTES(80) + 1, (ebpf_byte));

        parsed_hdr->ipv4.srcAddr = htonl(parsed_hdr->ipv4.srcAddr);
        ebpf_byte = ((char*)(&parsed_hdr->ipv4.srcAddr))[0];
        write_byte(hdr_start, BYTES(96) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ipv4.srcAddr))[1];
        write_byte(hdr_start, BYTES(96) + 1, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ipv4.srcAddr))[2];
        write_byte(hdr_start, BYTES(96) + 2, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ipv4.srcAddr))[3];
        write_byte(hdr_start, BYTES(96) + 3, (ebpf_byte));

        parsed_hdr->ipv4.dstAddr = htonl(parsed_hdr->ipv4.dstAddr);
        ebpf_byte = ((char*)(&parsed_hdr->ipv4.dstAddr))[0];
        write_byte(hdr_start, BYTES(128) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ipv4.dstAddr))[1];
        write_byte(hdr_start, BYTES(128) + 1, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ipv4.dstAddr))[2];
        write_byte(hdr_start, BYTES(128) + 2, (ebpf_byte));
        ebpf_byte = ((char*)(&parsed_hdr->ipv4.dstAddr))[3];
        write_byte(hdr_start, BYTES(128) + 3, (ebpf_byte));

        hdr_start += BYTES(160);
    }

    if (ostd.multicast_group != 0) {
        do_packet_clones(skb, &multicast_grp_tbl, ostd.multicast_group, NORMAL_MULTICAST, 2);
        return TC_ACT_SHOT;
    }
    skb->priority = ostd.class_of_service;
    if (!ostd.drop && ostd.egress_port == 0) {
        compiler_meta__->pass_to_kernel = true;
        return bpf_redirect(skb->ifindex, BPF_F_INGRESS);
    }
    return bpf_redirect(ostd.egress_port, 0);
}


SEC("classifier/tc-egress")
int tc_egress_func(SK_BUFF *skb) {
    struct psa_global_metadata *compiler_meta__ = (struct psa_global_metadata *) skb->cb;
    if (compiler_meta__->mark != 153) {
        return TC_ACT_OK;
    }
    ParserError_t ebpf_errorCode = NoError;
    void* pkt = ((void*)(long)skb->data);
    u8* hdr_start = pkt;
    void* ebpf_packetEnd = ((void*)(long)skb->data_end);
    u32 ebpf_zero = 0;
    u32 ebpf_one = 1;
    unsigned char ebpf_byte;
    u32 pkt_len = skb->len;
    u32 ebpf_input_port = skb->ifindex;
    if (ebpf_input_port == PSA_PORT_RECIRCULATE) {
        ebpf_input_port = P4C_PSA_PORT_RECIRCULATE;
    }
    struct metadata *user_meta;

    struct hdr_md *hdrMd;
    struct headers *parsed_hdr;
    hdrMd = BPF_MAP_LOOKUP_ELEM(hdr_md_cpumap, &ebpf_one);
    if (!hdrMd)
        return TC_ACT_SHOT;
    __builtin_memset(hdrMd, 0, sizeof(struct hdr_md));

    parsed_hdr = &(hdrMd->cpumap_hdr);
    user_meta = &(hdrMd->cpumap_usermeta);
    struct psa_egress_output_metadata_t ostd = {
       .clone = false,
            .drop = false,
        };

    struct psa_egress_input_metadata_t istd = {
            .class_of_service = skb->priority,
            .egress_port = ebpf_input_port,
            .packet_path = compiler_meta__->packet_path,
            .instance = compiler_meta__->instance,
            .parser_error = ebpf_errorCode,
        };
    {
        struct psa_egress_parser_input_metadata_t istd = {
            .egress_port = ebpf_input_port,
            .packet_path = compiler_meta__->packet_path,
        };
        goto start;
        parse_ipv4: {
/* extract(parsed_hdr->ipv4) */
            if ((u8*)ebpf_packetEnd < hdr_start + 20) {
                ebpf_errorCode = PacketTooShort;
                goto reject;
            }

            parsed_hdr->ipv4.version = (u8)((load_byte(hdr_start, BYTES(0)) >> 4) & EBPF_MASK(u8, 4));
            parsed_hdr->ipv4.ihl = (u8)((load_byte(hdr_start, BYTES(4))) & EBPF_MASK(u8, 4));
            parsed_hdr->ipv4.diffserv = (u8)((load_byte(hdr_start, BYTES(8))));
            parsed_hdr->ipv4.totalLen = (u16)((load_half(hdr_start, BYTES(16))));
            parsed_hdr->ipv4.identification = (u16)((load_half(hdr_start, BYTES(32))));
            parsed_hdr->ipv4.flags = (u8)((load_byte(hdr_start, BYTES(48)) >> 5) & EBPF_MASK(u8, 3));
            parsed_hdr->ipv4.fragOffset = (u16)((load_half(hdr_start, BYTES(51))) & EBPF_MASK(u16, 13));
            parsed_hdr->ipv4.ttl = (u8)((load_byte(hdr_start, BYTES(64))));
            parsed_hdr->ipv4.protocol = (u8)((load_byte(hdr_start, BYTES(72))));
            parsed_hdr->ipv4.hdrChecksum = (u16)((load_half(hdr_start, BYTES(80))));
            parsed_hdr->ipv4.srcAddr = (u32)((load_word(hdr_start, BYTES(96))));
            parsed_hdr->ipv4.dstAddr = (u32)((load_word(hdr_start, BYTES(128))));

            parsed_hdr->ipv4.ebpf_valid = 1;
            hdr_start += BYTES(160);

;
             goto accept;
        }
        start: {
/* extract(parsed_hdr->ethernet) */
            if ((u8*)ebpf_packetEnd < hdr_start + 14) {
                ebpf_errorCode = PacketTooShort;
                goto reject;
            }

            parsed_hdr->ethernet.dstAddr = (u64)((load_dword(hdr_start, BYTES(0)) >> 16) & EBPF_MASK(u64, 48));
            parsed_hdr->ethernet.srcAddr = (u64)((load_dword(hdr_start, BYTES(48)) >> 16) & EBPF_MASK(u64, 48));
            parsed_hdr->ethernet.etherType = (u16)((load_half(hdr_start, BYTES(96))));

            parsed_hdr->ethernet.ebpf_valid = 1;
            hdr_start += BYTES(112);

;
            u16 select_2;
                        select_2 = parsed_hdr->ethernet.etherType;
            if (select_2 == 0x800)goto parse_ipv4;
            if ((select_2 & 0x0) == (0x0 & 0x0))goto accept;
            else goto reject;
        }

        reject: {
            if (ebpf_errorCode == 0) {
                return XDP_ABORTED;
            }
            goto accept;
        }

    }
    accept:
    istd.parser_error = ebpf_errorCode;

    {

        u8 hit_2;
        {
        }
    }
    {
{
;
            ;
        }

        int outHeaderLength = 0;
        if (parsed_hdr->ethernet.ebpf_valid) {
            outHeaderLength += 112;
        }
        if (parsed_hdr->ipv4.ebpf_valid) {
            outHeaderLength += 160;
        }

        long outHeaderOffset = BYTES(outHeaderLength) - (hdr_start - (u8*)pkt);
        if (outHeaderOffset != 0) {
            int returnCode = 0;
            returnCode = bpf_skb_adjust_room(skb, outHeaderOffset, 1, 0);
            if (returnCode) {
                return XDP_ABORTED;
            }
        }
        pkt = ((void*)(long)skb->data);
        hdr_start = pkt;
        ebpf_packetEnd = ((void*)(long)skb->data_end);
        if (parsed_hdr->ethernet.ebpf_valid) {
            if ((u8*)ebpf_packetEnd < hdr_start + BYTES(112)) {
                return XDP_ABORTED;
            }
            
            parsed_hdr->ethernet.dstAddr = htonll(parsed_hdr->ethernet.dstAddr << 16);
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[0];
            write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[1];
            write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[2];
            write_byte(hdr_start, BYTES(0) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[3];
            write_byte(hdr_start, BYTES(0) + 3, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[4];
            write_byte(hdr_start, BYTES(0) + 4, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.dstAddr))[5];
            write_byte(hdr_start, BYTES(0) + 5, (ebpf_byte));

            parsed_hdr->ethernet.srcAddr = htonll(parsed_hdr->ethernet.srcAddr << 16);
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[0];
            write_byte(hdr_start, BYTES(48) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[1];
            write_byte(hdr_start, BYTES(48) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[2];
            write_byte(hdr_start, BYTES(48) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[3];
            write_byte(hdr_start, BYTES(48) + 3, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[4];
            write_byte(hdr_start, BYTES(48) + 4, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.srcAddr))[5];
            write_byte(hdr_start, BYTES(48) + 5, (ebpf_byte));

            parsed_hdr->ethernet.etherType = bpf_htons(parsed_hdr->ethernet.etherType);
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.etherType))[0];
            write_byte(hdr_start, BYTES(96) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ethernet.etherType))[1];
            write_byte(hdr_start, BYTES(96) + 1, (ebpf_byte));

            hdr_start += BYTES(112);
        }
        if (parsed_hdr->ipv4.ebpf_valid) {
            if ((u8*)ebpf_packetEnd < hdr_start + BYTES(160)) {
                return XDP_ABORTED;
            }
            
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.version))[0];
            write_partial_ex(hdr_start + BYTES(0) + 0, 4, 4, (ebpf_byte >> 0));

            ebpf_byte = ((char*)(&parsed_hdr->ipv4.ihl))[0];
            write_partial_ex(hdr_start + BYTES(4) + 0, 4, 0, (ebpf_byte >> 0));

            ebpf_byte = ((char*)(&parsed_hdr->ipv4.diffserv))[0];
            write_byte(hdr_start, BYTES(8) + 0, (ebpf_byte));

            parsed_hdr->ipv4.totalLen = bpf_htons(parsed_hdr->ipv4.totalLen);
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.totalLen))[0];
            write_byte(hdr_start, BYTES(16) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.totalLen))[1];
            write_byte(hdr_start, BYTES(16) + 1, (ebpf_byte));

            parsed_hdr->ipv4.identification = bpf_htons(parsed_hdr->ipv4.identification);
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.identification))[0];
            write_byte(hdr_start, BYTES(32) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.identification))[1];
            write_byte(hdr_start, BYTES(32) + 1, (ebpf_byte));

            ebpf_byte = ((char*)(&parsed_hdr->ipv4.flags))[0];
            write_partial_ex(hdr_start + BYTES(48) + 0, 3, 5, (ebpf_byte >> 0));

            parsed_hdr->ipv4.fragOffset = bpf_htons(parsed_hdr->ipv4.fragOffset << 3);
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.fragOffset))[0];
            write_partial_ex(hdr_start + BYTES(51) + 0, 5, 0, (ebpf_byte >> 3));
            write_partial_ex(hdr_start + BYTES(51) + 0 + 1, 3, 5, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.fragOffset))[1];
            write_partial_ex(hdr_start + BYTES(51) + 1, 5, 0, (ebpf_byte >> 3));

            ebpf_byte = ((char*)(&parsed_hdr->ipv4.ttl))[0];
            write_byte(hdr_start, BYTES(64) + 0, (ebpf_byte));

            ebpf_byte = ((char*)(&parsed_hdr->ipv4.protocol))[0];
            write_byte(hdr_start, BYTES(72) + 0, (ebpf_byte));

            parsed_hdr->ipv4.hdrChecksum = bpf_htons(parsed_hdr->ipv4.hdrChecksum);
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.hdrChecksum))[0];
            write_byte(hdr_start, BYTES(80) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.hdrChecksum))[1];
            write_byte(hdr_start, BYTES(80) + 1, (ebpf_byte));

            parsed_hdr->ipv4.srcAddr = htonl(parsed_hdr->ipv4.srcAddr);
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.srcAddr))[0];
            write_byte(hdr_start, BYTES(96) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.srcAddr))[1];
            write_byte(hdr_start, BYTES(96) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.srcAddr))[2];
            write_byte(hdr_start, BYTES(96) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.srcAddr))[3];
            write_byte(hdr_start, BYTES(96) + 3, (ebpf_byte));

            parsed_hdr->ipv4.dstAddr = htonl(parsed_hdr->ipv4.dstAddr);
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.dstAddr))[0];
            write_byte(hdr_start, BYTES(128) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.dstAddr))[1];
            write_byte(hdr_start, BYTES(128) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.dstAddr))[2];
            write_byte(hdr_start, BYTES(128) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&parsed_hdr->ipv4.dstAddr))[3];
            write_byte(hdr_start, BYTES(128) + 3, (ebpf_byte));

            hdr_start += BYTES(160);
        }

    }
    if (ostd.clone) {
        do_packet_clones(skb, &clone_session_tbl, ostd.clone_session_id, CLONE_E2E, 3);
    }

    if (ostd.drop) {
        return TC_ACT_SHOT;;
    }

    if (istd.egress_port == P4C_PSA_PORT_RECIRCULATE) {
        compiler_meta__->packet_path = RECIRCULATE;
        return bpf_redirect(PSA_PORT_RECIRCULATE, BPF_F_INGRESS);
    }

    
    return TC_ACT_OK;
}
char _license[] SEC("license") = "GPL";
