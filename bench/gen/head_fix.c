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

static const ParserError_t UnsupportedArp = 7;
static const ParserError_t InvalidIpv4HeaderLength = 8;
static const ParserError_t InvalidTcpHeaderLength = 9;
static const ParserError_t InvalidUdpLength = 10;

struct ethernet_t {
    u64 dst_addr; /* bit<48> */
    u64 src_addr; /* bit<48> */
    u16 ether_type; /* bit<16> */
    u8 ebpf_valid;
};
struct vlan_tag_t {
    u16 tci; /* bit<16> */
    u16 ether_type; /* bit<16> */
    u8 ebpf_valid;
};
struct arp_t {
    u16 hw_type; /* bit<16> */
    u16 proto_type; /* bit<16> */
    u8 hw_len; /* bit<8> */
    u8 proto_len; /* bit<8> */
    u16 op; /* bit<16> */
    u64 sender_hw; /* bit<48> */
    u32 sender_ip; /* bit<32> */
    u64 target_hw; /* bit<48> */
    u32 target_ip; /* bit<32> */
    u8 ebpf_valid;
};
struct ipv4_t {
    u8 version; /* bit<4> */
    u8 ihl; /* bit<4> */
    u8 tos; /* bit<8> */
    u16 len; /* bit<16> */
    u16 identification; /* bit<16> */
    u8 flags; /* bit<3> */
    u16 frag_offset; /* bit<13> */
    u8 ttl; /* bit<8> */
    u8 protocol; /* bit<8> */
    u16 hdr_checksum; /* bit<16> */
    u32 src_addr; /* bit<32> */
    u32 dst_addr; /* bit<32> */
    u8 ebpf_valid;
};
struct ipv4_options_4_t {
    u32 data; /* bit<32> */
    u8 ebpf_valid;
};
struct ipv4_options_8_t {
    u32 data1; /* bit<32> */
    u32 data2; /* bit<32> */
    u8 ebpf_valid;
};
struct ipv4_options_16_t {
    u8 data[16]; /* bit<128> */
    u8 ebpf_valid;
};
struct ipv4_options_32_t {
    u8 data1[16]; /* bit<128> */
    u8 data2[16]; /* bit<128> */
    u8 ebpf_valid;
};
struct ipv6_t {
    u32 version_class_label; /* bit<32> */
    u16 len; /* bit<16> */
    u8 next_header; /* bit<8> */
    u8 hop_limit; /* bit<8> */
    u8 src_addr[16]; /* bit<128> */
    u8 dst_addr[16]; /* bit<128> */
    u8 ebpf_valid;
};
struct icmpv6_t {
    u8 type; /* bit<8> */
    u8 code; /* bit<8> */
    u16 checksum; /* bit<16> */
    u32 data; /* bit<32> */
    u8 ebpf_valid;
};
struct nd_t {
    u8 type; /* bit<8> */
    u8 code; /* bit<8> */
    u16 checksum; /* bit<16> */
    u32 data; /* bit<32> */
    u8 target[16]; /* bit<128> */
    u8 ebpf_valid;
};
struct tcp_t {
    u16 src_port; /* bit<16> */
    u16 dst_port; /* bit<16> */
    u32 seq_no; /* bit<32> */
    u32 ack_no; /* bit<32> */
    u8 data_offset; /* bit<4> */
    u8 res; /* bit<4> */
    u8 flags; /* bit<8> */
    u16 window; /* bit<16> */
    u16 checksum; /* bit<16> */
    u16 urgent_ptr; /* bit<16> */
    u8 ebpf_valid;
};
struct udp_t {
    u16 src_port; /* bit<16> */
    u16 dst_port; /* bit<16> */
    u16 length; /* bit<16> */
    u16 checksum; /* bit<16> */
    u8 ebpf_valid;
};
struct headers_t {
    struct ethernet_t ethernet; /* ethernet_t */
    struct vlan_tag_t vlan1; /* vlan_tag_t */
    struct vlan_tag_t vlan2; /* vlan_tag_t */
    struct vlan_tag_t vlan3; /* vlan_tag_t */
    struct vlan_tag_t vlan4; /* vlan_tag_t */
    struct ipv4_t ipv4; /* ipv4_t */
    struct ipv4_options_32_t ipv4_options_32; /* ipv4_options_32_t */
    struct ipv4_options_16_t ipv4_options_16; /* ipv4_options_16_t */
    struct ipv4_options_8_t ipv4_options_8; /* ipv4_options_8_t */
    struct ipv4_options_4_t ipv4_options_4; /* ipv4_options_4_t */
    struct ipv6_t ipv6; /* ipv6_t */
};
struct metadata_t {
    struct arp_t arp; /* arp_t */
    struct nd_t nd; /* nd_t */
    u32 ipv4_src; /* bit<32> */
    u32 ipv4_dst; /* bit<32> */
    u8 ipv6_src[16]; /* bit<128> */
    u8 ipv6_dst[16]; /* bit<128> */
    u8 has_addresses; /* bool */
    u8 protocol; /* bit<8> */
    u32 l4_offset; /* bit<32> */
    u8 has_ports; /* bool */
    u16 src_port; /* bit<16> */
    u16 dst_port; /* bit<16> */
    u8 options_len; /* bit<8> */
};
struct empty_t {
};
struct ingress_eth_dst_key {
    u64 field0; /* hdr.ethernet.dst_addr */
} __attribute__((aligned(8)));
#define INGRESS_ETH_DST_ACT_INGRESS_ETH_DST_MATCH 1
struct ingress_eth_dst_value {
    unsigned int action;
    union {
        struct {
        } _NoAction;
        struct {
        } ingress_eth_dst_match;
    } u;
    struct {
        u64 packets;
    } ingress_eth_dst_hits;
};
struct ingress_eth_src_key {
    u64 field0; /* hdr.ethernet.src_addr */
} __attribute__((aligned(8)));
#define INGRESS_ETH_SRC_ACT_INGRESS_ETH_SRC_MATCH 1
struct ingress_eth_src_value {
    unsigned int action;
    union {
        struct {
        } _NoAction;
        struct {
        } ingress_eth_src_match;
    } u;
    struct {
        u64 packets;
    } ingress_eth_src_hits;
};
struct ingress_ipv4_dst_key {
    u32 field0; /* meta.ipv4_dst */
} __attribute__((aligned(4)));
#define INGRESS_IPV4_DST_ACT_INGRESS_IPV4_DST_MATCH 1
struct ingress_ipv4_dst_value {
    unsigned int action;
    union {
        struct {
        } _NoAction;
        struct {
        } ingress_ipv4_dst_match;
    } u;
    struct {
        u64 packets;
    } ingress_ipv4_dst_hits;
};
struct ingress_ipv4_src_key {
    u32 field0; /* meta.ipv4_src */
} __attribute__((aligned(4)));
#define INGRESS_IPV4_SRC_ACT_INGRESS_IPV4_SRC_MATCH 1
struct ingress_ipv4_src_value {
    unsigned int action;
    union {
        struct {
        } _NoAction;
        struct {
        } ingress_ipv4_src_match;
    } u;
    struct {
        u64 packets;
    } ingress_ipv4_src_hits;
};
struct ingress_ipv6_dst_key {
    u8 field0[16]; /* meta.ipv6_dst */
} __attribute__((aligned(4)));
#define INGRESS_IPV6_DST_ACT_INGRESS_IPV6_DST_MATCH 1
struct ingress_ipv6_dst_value {
    unsigned int action;
    union {
        struct {
        } _NoAction;
        struct {
        } ingress_ipv6_dst_match;
    } u;
    struct {
        u64 packets;
    } ingress_ipv6_dst_hits;
};
struct ingress_ipv6_src_key {
    u8 field0[16]; /* meta.ipv6_src */
} __attribute__((aligned(4)));
#define INGRESS_IPV6_SRC_ACT_INGRESS_IPV6_SRC_MATCH 1
struct ingress_ipv6_src_value {
    unsigned int action;
    union {
        struct {
        } _NoAction;
        struct {
        } ingress_ipv6_src_match;
    } u;
    struct {
        u64 packets;
    } ingress_ipv6_src_hits;
};
struct ingress_port_dst_key {
    u16 field0; /* meta.dst_port */
    u8 field1; /* meta.protocol */
} __attribute__((aligned(4)));
#define INGRESS_PORT_DST_ACT_INGRESS_PORT_DST_MATCH 1
struct ingress_port_dst_value {
    unsigned int action;
    union {
        struct {
        } _NoAction;
        struct {
        } ingress_port_dst_match;
    } u;
    struct {
        u64 packets;
    } ingress_port_dst_hits;
};
struct ingress_port_src_key {
    u16 field0; /* meta.src_port */
    u8 field1; /* meta.protocol */
} __attribute__((aligned(4)));
#define INGRESS_PORT_SRC_ACT_INGRESS_PORT_SRC_MATCH 1
struct ingress_port_src_value {
    unsigned int action;
    union {
        struct {
        } _NoAction;
        struct {
        } ingress_port_src_match;
    } u;
    struct {
        u64 packets;
    } ingress_port_src_hits;
};
struct ingress_verdicts_value {
    u64 bytes;
    u64 packets;
};

struct lookup_tbl_val {
    u32 table[2048];
};

struct hdr_md {
    struct headers_t cpumap_hdr;
    struct metadata_t cpumap_usermeta;
    __u8 __hook;
};

struct xdp2tc_metadata {
    struct headers_t headers;
    struct psa_ingress_output_metadata_t ostd;
    __u32 packetOffsetInBits;
    __u16 pkt_ether_type;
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
REGISTER_TABLE(ingress_eth_dst, BPF_MAP_TYPE_HASH, struct ingress_eth_dst_key, struct ingress_eth_dst_value, 10000)
BPF_ANNOTATE_KV_PAIR(ingress_eth_dst, struct ingress_eth_dst_key, struct ingress_eth_dst_value)
REGISTER_TABLE(ingress_eth_dst_defaultAction, BPF_MAP_TYPE_ARRAY, u32, struct ingress_eth_dst_value, 1)
BPF_ANNOTATE_KV_PAIR(ingress_eth_dst_defaultAction, u32, struct ingress_eth_dst_value)
REGISTER_TABLE(ingress_eth_src, BPF_MAP_TYPE_HASH, struct ingress_eth_src_key, struct ingress_eth_src_value, 10000)
BPF_ANNOTATE_KV_PAIR(ingress_eth_src, struct ingress_eth_src_key, struct ingress_eth_src_value)
REGISTER_TABLE(ingress_eth_src_defaultAction, BPF_MAP_TYPE_ARRAY, u32, struct ingress_eth_src_value, 1)
BPF_ANNOTATE_KV_PAIR(ingress_eth_src_defaultAction, u32, struct ingress_eth_src_value)
REGISTER_TABLE(ingress_ipv4_dst, BPF_MAP_TYPE_HASH, struct ingress_ipv4_dst_key, struct ingress_ipv4_dst_value, 10000)
BPF_ANNOTATE_KV_PAIR(ingress_ipv4_dst, struct ingress_ipv4_dst_key, struct ingress_ipv4_dst_value)
REGISTER_TABLE(ingress_ipv4_dst_defaultAction, BPF_MAP_TYPE_ARRAY, u32, struct ingress_ipv4_dst_value, 1)
BPF_ANNOTATE_KV_PAIR(ingress_ipv4_dst_defaultAction, u32, struct ingress_ipv4_dst_value)
REGISTER_TABLE(ingress_ipv4_src, BPF_MAP_TYPE_HASH, struct ingress_ipv4_src_key, struct ingress_ipv4_src_value, 10000)
BPF_ANNOTATE_KV_PAIR(ingress_ipv4_src, struct ingress_ipv4_src_key, struct ingress_ipv4_src_value)
REGISTER_TABLE(ingress_ipv4_src_defaultAction, BPF_MAP_TYPE_ARRAY, u32, struct ingress_ipv4_src_value, 1)
BPF_ANNOTATE_KV_PAIR(ingress_ipv4_src_defaultAction, u32, struct ingress_ipv4_src_value)
REGISTER_TABLE(ingress_ipv6_dst, BPF_MAP_TYPE_HASH, struct ingress_ipv6_dst_key, struct ingress_ipv6_dst_value, 10000)
BPF_ANNOTATE_KV_PAIR(ingress_ipv6_dst, struct ingress_ipv6_dst_key, struct ingress_ipv6_dst_value)
REGISTER_TABLE(ingress_ipv6_dst_defaultAction, BPF_MAP_TYPE_ARRAY, u32, struct ingress_ipv6_dst_value, 1)
BPF_ANNOTATE_KV_PAIR(ingress_ipv6_dst_defaultAction, u32, struct ingress_ipv6_dst_value)
REGISTER_TABLE(ingress_ipv6_src, BPF_MAP_TYPE_HASH, struct ingress_ipv6_src_key, struct ingress_ipv6_src_value, 10000)
BPF_ANNOTATE_KV_PAIR(ingress_ipv6_src, struct ingress_ipv6_src_key, struct ingress_ipv6_src_value)
REGISTER_TABLE(ingress_ipv6_src_defaultAction, BPF_MAP_TYPE_ARRAY, u32, struct ingress_ipv6_src_value, 1)
BPF_ANNOTATE_KV_PAIR(ingress_ipv6_src_defaultAction, u32, struct ingress_ipv6_src_value)
REGISTER_TABLE(ingress_port_dst, BPF_MAP_TYPE_HASH, struct ingress_port_dst_key, struct ingress_port_dst_value, 131072)
BPF_ANNOTATE_KV_PAIR(ingress_port_dst, struct ingress_port_dst_key, struct ingress_port_dst_value)
REGISTER_TABLE(ingress_port_dst_defaultAction, BPF_MAP_TYPE_ARRAY, u32, struct ingress_port_dst_value, 1)
BPF_ANNOTATE_KV_PAIR(ingress_port_dst_defaultAction, u32, struct ingress_port_dst_value)
REGISTER_TABLE(ingress_port_src, BPF_MAP_TYPE_HASH, struct ingress_port_src_key, struct ingress_port_src_value, 131072)
BPF_ANNOTATE_KV_PAIR(ingress_port_src, struct ingress_port_src_key, struct ingress_port_src_value)
REGISTER_TABLE(ingress_port_src_defaultAction, BPF_MAP_TYPE_ARRAY, u32, struct ingress_port_src_value, 1)
BPF_ANNOTATE_KV_PAIR(ingress_port_src_defaultAction, u32, struct ingress_port_src_value)
REGISTER_TABLE(ingress_verdicts, BPF_MAP_TYPE_ARRAY, u32, struct ingress_verdicts_value, 3)
BPF_ANNOTATE_KV_PAIR(ingress_verdicts, u32, struct ingress_verdicts_value)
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
static __always_inline int process(struct xdp_md *skb, struct headers_t *hdr, struct psa_ingress_output_metadata_t *ostd, struct psa_global_metadata *compiler_meta__, struct empty_t *resubmit_meta)
{
    ParserError_t ebpf_errorCode = NoError;
    void* pkt = ((void*)(long)skb->data);
    u8* hdr_start = pkt;
    void* ebpf_packetEnd = ((void*)(long)skb->data_end);
    u32 ebpf_zero = 0;
    u32 ebpf_one = 1;
    unsigned char ebpf_byte;
    u32 pkt_len = skb->data_end - skb->data;
    u32 ebpf_input_port = skb->ingress_ifindex;
    if (ebpf_input_port == PSA_PORT_RECIRCULATE) {
        ebpf_input_port = P4C_PSA_PORT_RECIRCULATE;
    }

    struct metadata_t *meta;
    struct hdr_md *hdrMd;

    hdrMd = BPF_MAP_LOOKUP_ELEM(hdr_md_cpumap, &ebpf_zero);
    if (!hdrMd)
        return XDP_DROP;
    __builtin_memset(hdrMd, 0, sizeof(struct hdr_md));

    hdr = &(hdrMd->cpumap_hdr);
    meta = &(hdrMd->cpumap_usermeta);
    {
        struct psa_ingress_parser_input_metadata_t istd = {
            .ingress_port = ebpf_input_port,
            .packet_path = compiler_meta__->packet_path,
        };
        struct icmpv6_t icmpv6_0;
        struct tcp_t tcp_0;
        struct udp_t udp_0;
        u32 tmp;
        u32 tmp_0;
        u8 tmp_1;
        u8 tmp_2;
        goto start;
        parse_arp: {
            {
                u8* hdr_start_save = hdr_start;
                if ((u8*)ebpf_packetEnd < hdr_start + 28) {
                    ebpf_errorCode = PacketTooShort;
                    goto reject;
                }

                meta->arp.hw_type = (u16)((load_half(hdr_start, BYTES(0))));
                meta->arp.proto_type = (u16)((load_half(hdr_start, BYTES(16))));
                meta->arp.hw_len = (u8)((load_byte(hdr_start, BYTES(32))));
                meta->arp.proto_len = (u8)((load_byte(hdr_start, BYTES(40))));
                meta->arp.op = (u16)((load_half(hdr_start, BYTES(48))));
                meta->arp.sender_hw = (u64)((load_dword(hdr_start, BYTES(64)) >> 16) & EBPF_MASK(u64, 48));
                meta->arp.sender_ip = (u32)((load_word(hdr_start, BYTES(112))));
                meta->arp.target_hw = (u64)((load_dword(hdr_start, BYTES(144)) >> 16) & EBPF_MASK(u64, 48));
                meta->arp.target_ip = (u32)((load_word(hdr_start, BYTES(192))));

                meta->arp.ebpf_valid = 1;
                hdr_start += BYTES(224);

                hdr_start = hdr_start_save;
            }
/* verify((((meta->arp.hw_type == 1 && meta->arp.proto_type == 0x800) && meta->arp.hw_len == 6) && meta->arp.proto_len == 4), UnsupportedArp) */
            if (!((((meta->arp.hw_type == 1 && meta->arp.proto_type == 0x800) && meta->arp.hw_len == 6) && meta->arp.proto_len == 4))) {
                ebpf_errorCode = UnsupportedArp;
                goto reject;
            }
;
                        meta->has_addresses = true;             goto accept;
        }
        parse_icmpv6: {
            {
                u8* hdr_start_save = hdr_start;
                if ((u8*)ebpf_packetEnd < hdr_start + 8) {
                    ebpf_errorCode = PacketTooShort;
                    goto reject;
                }

                icmpv6_0.type = (u8)((load_byte(hdr_start, BYTES(0))));
                icmpv6_0.code = (u8)((load_byte(hdr_start, BYTES(8))));
                icmpv6_0.checksum = (u16)((load_half(hdr_start, BYTES(16))));
                icmpv6_0.data = (u32)((load_word(hdr_start, BYTES(32))));

                icmpv6_0.ebpf_valid = 1;
                hdr_start += BYTES(64);

                hdr_start = hdr_start_save;
            }
            u8 select_0;
                        select_0 = icmpv6_0.type;
            if (select_0 == 135)goto parse_nd;
            if (select_0 == 136)goto parse_nd;
            if ((select_0 & 0x0) == (0x0 & 0x0))goto accept;
            else goto reject;
        }
        parse_ipv4: {
/* extract(hdr->ipv4) */
            if ((u8*)ebpf_packetEnd < hdr_start + 20) {
                ebpf_errorCode = PacketTooShort;
                goto reject;
            }

            hdr->ipv4.version = (u8)((load_byte(hdr_start, BYTES(0)) >> 4) & EBPF_MASK(u8, 4));
            hdr->ipv4.ihl = (u8)((load_byte(hdr_start, BYTES(4))) & EBPF_MASK(u8, 4));
            hdr->ipv4.tos = (u8)((load_byte(hdr_start, BYTES(8))));
            hdr->ipv4.len = (u16)((load_half(hdr_start, BYTES(16))));
            hdr->ipv4.identification = (u16)((load_half(hdr_start, BYTES(32))));
            hdr->ipv4.flags = (u8)((load_byte(hdr_start, BYTES(48)) >> 5) & EBPF_MASK(u8, 3));
            hdr->ipv4.frag_offset = (u16)((load_half(hdr_start, BYTES(51))) & EBPF_MASK(u16, 13));
            hdr->ipv4.ttl = (u8)((load_byte(hdr_start, BYTES(64))));
            hdr->ipv4.protocol = (u8)((load_byte(hdr_start, BYTES(72))));
            hdr->ipv4.hdr_checksum = (u16)((load_half(hdr_start, BYTES(80))));
            hdr->ipv4.src_addr = (u32)((load_word(hdr_start, BYTES(96))));
            hdr->ipv4.dst_addr = (u32)((load_word(hdr_start, BYTES(128))));

            hdr->ipv4.ebpf_valid = 1;
            hdr_start += BYTES(160);

;
/* verify((hdr->ipv4.ihl >= 5), InvalidIpv4HeaderLength) */
            if (!((hdr->ipv4.ihl >= 5))) {
                ebpf_errorCode = InvalidIpv4HeaderLength;
                goto reject;
            }
;
                        meta->protocol = hdr->ipv4.protocol;                        meta->l4_offset = (meta->l4_offset + ((u32)hdr->ipv4.ihl << 2));                        meta->options_len = ((u8)hdr->ipv4.ihl + 251);            u8 select_1;
                        select_1 = meta->options_len;
            if (select_1 == 0)goto parse_l4;
            if ((select_1 & 8) == (8 & 8))goto parse_ipv4_options_32;
            if ((select_1 & 4) == (4 & 4))goto parse_ipv4_options_16;
            if ((select_1 & 2) == (2 & 2))goto parse_ipv4_options_8;
            if ((select_1 & 0x0) == (0x0 & 0x0))goto parse_ipv4_options_4;
            else goto reject;
        }
        parse_ipv4_options_16: {
/* extract(hdr->ipv4_options_16) */
            if ((u8*)ebpf_packetEnd < hdr_start + 16) {
                ebpf_errorCode = PacketTooShort;
                goto reject;
            }

            hdr->ipv4_options_16.data[0] = (u8)((load_byte(hdr_start, BYTES(0) + 0) >> 0));
            hdr->ipv4_options_16.data[1] = (u8)((load_byte(hdr_start, BYTES(0) + 1) >> 0));
            hdr->ipv4_options_16.data[2] = (u8)((load_byte(hdr_start, BYTES(0) + 2) >> 0));
            hdr->ipv4_options_16.data[3] = (u8)((load_byte(hdr_start, BYTES(0) + 3) >> 0));
            hdr->ipv4_options_16.data[4] = (u8)((load_byte(hdr_start, BYTES(0) + 4) >> 0));
            hdr->ipv4_options_16.data[5] = (u8)((load_byte(hdr_start, BYTES(0) + 5) >> 0));
            hdr->ipv4_options_16.data[6] = (u8)((load_byte(hdr_start, BYTES(0) + 6) >> 0));
            hdr->ipv4_options_16.data[7] = (u8)((load_byte(hdr_start, BYTES(0) + 7) >> 0));
            hdr->ipv4_options_16.data[8] = (u8)((load_byte(hdr_start, BYTES(0) + 8) >> 0));
            hdr->ipv4_options_16.data[9] = (u8)((load_byte(hdr_start, BYTES(0) + 9) >> 0));
            hdr->ipv4_options_16.data[10] = (u8)((load_byte(hdr_start, BYTES(0) + 10) >> 0));
            hdr->ipv4_options_16.data[11] = (u8)((load_byte(hdr_start, BYTES(0) + 11) >> 0));
            hdr->ipv4_options_16.data[12] = (u8)((load_byte(hdr_start, BYTES(0) + 12) >> 0));
            hdr->ipv4_options_16.data[13] = (u8)((load_byte(hdr_start, BYTES(0) + 13) >> 0));
            hdr->ipv4_options_16.data[14] = (u8)((load_byte(hdr_start, BYTES(0) + 14) >> 0));
            hdr->ipv4_options_16.data[15] = (u8)((load_byte(hdr_start, BYTES(0) + 15) >> 0));

            hdr->ipv4_options_16.ebpf_valid = 1;
            hdr_start += BYTES(128);

;
            u8 select_2;
                        select_2 = meta->options_len;
            if (select_2 == 4)goto parse_l4;
            if ((select_2 & 2) == (2 & 2))goto parse_ipv4_options_8;
            if ((select_2 & 0x0) == (0x0 & 0x0))goto parse_ipv4_options_4;
            else goto reject;
        }
        parse_ipv4_options_32: {
/* extract(hdr->ipv4_options_32) */
            if ((u8*)ebpf_packetEnd < hdr_start + 32) {
                ebpf_errorCode = PacketTooShort;
                goto reject;
            }

            hdr->ipv4_options_32.data1[0] = (u8)((load_byte(hdr_start, BYTES(0) + 0) >> 0));
            hdr->ipv4_options_32.data1[1] = (u8)((load_byte(hdr_start, BYTES(0) + 1) >> 0));
            hdr->ipv4_options_32.data1[2] = (u8)((load_byte(hdr_start, BYTES(0) + 2) >> 0));
            hdr->ipv4_options_32.data1[3] = (u8)((load_byte(hdr_start, BYTES(0) + 3) >> 0));
            hdr->ipv4_options_32.data1[4] = (u8)((load_byte(hdr_start, BYTES(0) + 4) >> 0));
            hdr->ipv4_options_32.data1[5] = (u8)((load_byte(hdr_start, BYTES(0) + 5) >> 0));
            hdr->ipv4_options_32.data1[6] = (u8)((load_byte(hdr_start, BYTES(0) + 6) >> 0));
            hdr->ipv4_options_32.data1[7] = (u8)((load_byte(hdr_start, BYTES(0) + 7) >> 0));
            hdr->ipv4_options_32.data1[8] = (u8)((load_byte(hdr_start, BYTES(0) + 8) >> 0));
            hdr->ipv4_options_32.data1[9] = (u8)((load_byte(hdr_start, BYTES(0) + 9) >> 0));
            hdr->ipv4_options_32.data1[10] = (u8)((load_byte(hdr_start, BYTES(0) + 10) >> 0));
            hdr->ipv4_options_32.data1[11] = (u8)((load_byte(hdr_start, BYTES(0) + 11) >> 0));
            hdr->ipv4_options_32.data1[12] = (u8)((load_byte(hdr_start, BYTES(0) + 12) >> 0));
            hdr->ipv4_options_32.data1[13] = (u8)((load_byte(hdr_start, BYTES(0) + 13) >> 0));
            hdr->ipv4_options_32.data1[14] = (u8)((load_byte(hdr_start, BYTES(0) + 14) >> 0));
            hdr->ipv4_options_32.data1[15] = (u8)((load_byte(hdr_start, BYTES(0) + 15) >> 0));
            hdr->ipv4_options_32.data2[0] = (u8)((load_byte(hdr_start, BYTES(128) + 0) >> 0));
            hdr->ipv4_options_32.data2[1] = (u8)((load_byte(hdr_start, BYTES(128) + 1) >> 0));
            hdr->ipv4_options_32.data2[2] = (u8)((load_byte(hdr_start, BYTES(128) + 2) >> 0));
            hdr->ipv4_options_32.data2[3] = (u8)((load_byte(hdr_start, BYTES(128) + 3) >> 0));
            hdr->ipv4_options_32.data2[4] = (u8)((load_byte(hdr_start, BYTES(128) + 4) >> 0));
            hdr->ipv4_options_32.data2[5] = (u8)((load_byte(hdr_start, BYTES(128) + 5) >> 0));
            hdr->ipv4_options_32.data2[6] = (u8)((load_byte(hdr_start, BYTES(128) + 6) >> 0));
            hdr->ipv4_options_32.data2[7] = (u8)((load_byte(hdr_start, BYTES(128) + 7) >> 0));
            hdr->ipv4_options_32.data2[8] = (u8)((load_byte(hdr_start, BYTES(128) + 8) >> 0));
            hdr->ipv4_options_32.data2[9] = (u8)((load_byte(hdr_start, BYTES(128) + 9) >> 0));
            hdr->ipv4_options_32.data2[10] = (u8)((load_byte(hdr_start, BYTES(128) + 10) >> 0));
            hdr->ipv4_options_32.data2[11] = (u8)((load_byte(hdr_start, BYTES(128) + 11) >> 0));
            hdr->ipv4_options_32.data2[12] = (u8)((load_byte(hdr_start, BYTES(128) + 12) >> 0));
            hdr->ipv4_options_32.data2[13] = (u8)((load_byte(hdr_start, BYTES(128) + 13) >> 0));
            hdr->ipv4_options_32.data2[14] = (u8)((load_byte(hdr_start, BYTES(128) + 14) >> 0));
            hdr->ipv4_options_32.data2[15] = (u8)((load_byte(hdr_start, BYTES(128) + 15) >> 0));

            hdr->ipv4_options_32.ebpf_valid = 1;
            hdr_start += BYTES(256);

;
            u8 select_3;
                        select_3 = meta->options_len;
            if (select_3 == 8)goto parse_l4;
            if ((select_3 & 2) == (2 & 2))goto parse_ipv4_options_8;
            if ((select_3 & 0x0) == (0x0 & 0x0))goto parse_ipv4_options_4;
            else goto reject;
        }
        parse_ipv4_options_4: {
/* extract(hdr->ipv4_options_4) */
            if ((u8*)ebpf_packetEnd < hdr_start + 4) {
                ebpf_errorCode = PacketTooShort;
                goto reject;
            }

            hdr->ipv4_options_4.data = (u32)((load_word(hdr_start, BYTES(0))));

            hdr->ipv4_options_4.ebpf_valid = 1;
            hdr_start += BYTES(32);

;
             goto parse_l4;
        }
        parse_ipv4_options_8: {
/* extract(hdr->ipv4_options_8) */
            if ((u8*)ebpf_packetEnd < hdr_start + 8) {
                ebpf_errorCode = PacketTooShort;
                goto reject;
            }

            hdr->ipv4_options_8.data1 = (u32)((load_word(hdr_start, BYTES(0))));
            hdr->ipv4_options_8.data2 = (u32)((load_word(hdr_start, BYTES(32))));

            hdr->ipv4_options_8.ebpf_valid = 1;
            hdr_start += BYTES(64);

;
            u8 select_4;
                        select_4 = meta->options_len;
            if ((select_4 & 1) == (1 & 1))goto parse_ipv4_options_4;
            if ((select_4 & 0x0) == (0x0 & 0x0))goto parse_l4;
            else goto reject;
        }
        parse_ipv6: {
/* extract(hdr->ipv6) */
            if ((u8*)ebpf_packetEnd < hdr_start + 40) {
                ebpf_errorCode = PacketTooShort;
                goto reject;
            }

            hdr->ipv6.version_class_label = (u32)((load_word(hdr_start, BYTES(0))));
            hdr->ipv6.len = (u16)((load_half(hdr_start, BYTES(32))));
            hdr->ipv6.next_header = (u8)((load_byte(hdr_start, BYTES(48))));
            hdr->ipv6.hop_limit = (u8)((load_byte(hdr_start, BYTES(56))));
            hdr->ipv6.src_addr[0] = (u8)((load_byte(hdr_start, BYTES(64) + 0) >> 0));
            hdr->ipv6.src_addr[1] = (u8)((load_byte(hdr_start, BYTES(64) + 1) >> 0));
            hdr->ipv6.src_addr[2] = (u8)((load_byte(hdr_start, BYTES(64) + 2) >> 0));
            hdr->ipv6.src_addr[3] = (u8)((load_byte(hdr_start, BYTES(64) + 3) >> 0));
            hdr->ipv6.src_addr[4] = (u8)((load_byte(hdr_start, BYTES(64) + 4) >> 0));
            hdr->ipv6.src_addr[5] = (u8)((load_byte(hdr_start, BYTES(64) + 5) >> 0));
            hdr->ipv6.src_addr[6] = (u8)((load_byte(hdr_start, BYTES(64) + 6) >> 0));
            hdr->ipv6.src_addr[7] = (u8)((load_byte(hdr_start, BYTES(64) + 7) >> 0));
            hdr->ipv6.src_addr[8] = (u8)((load_byte(hdr_start, BYTES(64) + 8) >> 0));
            hdr->ipv6.src_addr[9] = (u8)((load_byte(hdr_start, BYTES(64) + 9) >> 0));
            hdr->ipv6.src_addr[10] = (u8)((load_byte(hdr_start, BYTES(64) + 10) >> 0));
            hdr->ipv6.src_addr[11] = (u8)((load_byte(hdr_start, BYTES(64) + 11) >> 0));
            hdr->ipv6.src_addr[12] = (u8)((load_byte(hdr_start, BYTES(64) + 12) >> 0));
            hdr->ipv6.src_addr[13] = (u8)((load_byte(hdr_start, BYTES(64) + 13) >> 0));
            hdr->ipv6.src_addr[14] = (u8)((load_byte(hdr_start, BYTES(64) + 14) >> 0));
            hdr->ipv6.src_addr[15] = (u8)((load_byte(hdr_start, BYTES(64) + 15) >> 0));
            hdr->ipv6.dst_addr[0] = (u8)((load_byte(hdr_start, BYTES(192) + 0) >> 0));
            hdr->ipv6.dst_addr[1] = (u8)((load_byte(hdr_start, BYTES(192) + 1) >> 0));
            hdr->ipv6.dst_addr[2] = (u8)((load_byte(hdr_start, BYTES(192) + 2) >> 0));
            hdr->ipv6.dst_addr[3] = (u8)((load_byte(hdr_start, BYTES(192) + 3) >> 0));
            hdr->ipv6.dst_addr[4] = (u8)((load_byte(hdr_start, BYTES(192) + 4) >> 0));
            hdr->ipv6.dst_addr[5] = (u8)((load_byte(hdr_start, BYTES(192) + 5) >> 0));
            hdr->ipv6.dst_addr[6] = (u8)((load_byte(hdr_start, BYTES(192) + 6) >> 0));
            hdr->ipv6.dst_addr[7] = (u8)((load_byte(hdr_start, BYTES(192) + 7) >> 0));
            hdr->ipv6.dst_addr[8] = (u8)((load_byte(hdr_start, BYTES(192) + 8) >> 0));
            hdr->ipv6.dst_addr[9] = (u8)((load_byte(hdr_start, BYTES(192) + 9) >> 0));
            hdr->ipv6.dst_addr[10] = (u8)((load_byte(hdr_start, BYTES(192) + 10) >> 0));
            hdr->ipv6.dst_addr[11] = (u8)((load_byte(hdr_start, BYTES(192) + 11) >> 0));
            hdr->ipv6.dst_addr[12] = (u8)((load_byte(hdr_start, BYTES(192) + 12) >> 0));
            hdr->ipv6.dst_addr[13] = (u8)((load_byte(hdr_start, BYTES(192) + 13) >> 0));
            hdr->ipv6.dst_addr[14] = (u8)((load_byte(hdr_start, BYTES(192) + 14) >> 0));
            hdr->ipv6.dst_addr[15] = (u8)((load_byte(hdr_start, BYTES(192) + 15) >> 0));

            hdr->ipv6.ebpf_valid = 1;
            hdr_start += BYTES(320);

;
                        meta->has_addresses = true;                        meta->protocol = hdr->ipv6.next_header;                        meta->l4_offset = (meta->l4_offset + 40);            u8 select_5;
                        select_5 = hdr->ipv6.next_header;
            if (select_5 == 58)goto parse_icmpv6;
            if ((select_5 & 0x0) == (0x0 & 0x0))goto parse_l4;
            else goto reject;
        }
        parse_l4: {
                        meta->has_addresses = true;            u8 select_6;
                        select_6 = meta->protocol;
            if (select_6 == 6)goto parse_tcp;
            if (select_6 == 17)goto parse_udp;
            if ((select_6 & 0x0) == (0x0 & 0x0))goto accept;
            else goto reject;
        }
        parse_nd: {
            {
                u8* hdr_start_save = hdr_start;
                if ((u8*)ebpf_packetEnd < hdr_start + 24) {
                    ebpf_errorCode = PacketTooShort;
                    goto reject;
                }

                meta->nd.type = (u8)((load_byte(hdr_start, BYTES(0))));
                meta->nd.code = (u8)((load_byte(hdr_start, BYTES(8))));
                meta->nd.checksum = (u16)((load_half(hdr_start, BYTES(16))));
                meta->nd.data = (u32)((load_word(hdr_start, BYTES(32))));
                meta->nd.target[0] = (u8)((load_byte(hdr_start, BYTES(64) + 0) >> 0));
                meta->nd.target[1] = (u8)((load_byte(hdr_start, BYTES(64) + 1) >> 0));
                meta->nd.target[2] = (u8)((load_byte(hdr_start, BYTES(64) + 2) >> 0));
                meta->nd.target[3] = (u8)((load_byte(hdr_start, BYTES(64) + 3) >> 0));
                meta->nd.target[4] = (u8)((load_byte(hdr_start, BYTES(64) + 4) >> 0));
                meta->nd.target[5] = (u8)((load_byte(hdr_start, BYTES(64) + 5) >> 0));
                meta->nd.target[6] = (u8)((load_byte(hdr_start, BYTES(64) + 6) >> 0));
                meta->nd.target[7] = (u8)((load_byte(hdr_start, BYTES(64) + 7) >> 0));
                meta->nd.target[8] = (u8)((load_byte(hdr_start, BYTES(64) + 8) >> 0));
                meta->nd.target[9] = (u8)((load_byte(hdr_start, BYTES(64) + 9) >> 0));
                meta->nd.target[10] = (u8)((load_byte(hdr_start, BYTES(64) + 10) >> 0));
                meta->nd.target[11] = (u8)((load_byte(hdr_start, BYTES(64) + 11) >> 0));
                meta->nd.target[12] = (u8)((load_byte(hdr_start, BYTES(64) + 12) >> 0));
                meta->nd.target[13] = (u8)((load_byte(hdr_start, BYTES(64) + 13) >> 0));
                meta->nd.target[14] = (u8)((load_byte(hdr_start, BYTES(64) + 14) >> 0));
                meta->nd.target[15] = (u8)((load_byte(hdr_start, BYTES(64) + 15) >> 0));

                meta->nd.ebpf_valid = 1;
                hdr_start += BYTES(192);

                hdr_start = hdr_start_save;
            }
             goto accept;
        }
        parse_tcp: {
            {
                u8* hdr_start_save = hdr_start;
                if ((u8*)ebpf_packetEnd < hdr_start + 20) {
                    ebpf_errorCode = PacketTooShort;
                    goto reject;
                }

                tcp_0.src_port = (u16)((load_half(hdr_start, BYTES(0))));
                tcp_0.dst_port = (u16)((load_half(hdr_start, BYTES(16))));
                tcp_0.seq_no = (u32)((load_word(hdr_start, BYTES(32))));
                tcp_0.ack_no = (u32)((load_word(hdr_start, BYTES(64))));
                tcp_0.data_offset = (u8)((load_byte(hdr_start, BYTES(96)) >> 4) & EBPF_MASK(u8, 4));
                tcp_0.res = (u8)((load_byte(hdr_start, BYTES(100))) & EBPF_MASK(u8, 4));
                tcp_0.flags = (u8)((load_byte(hdr_start, BYTES(104))));
                tcp_0.window = (u16)((load_half(hdr_start, BYTES(112))));
                tcp_0.checksum = (u16)((load_half(hdr_start, BYTES(128))));
                tcp_0.urgent_ptr = (u16)((load_half(hdr_start, BYTES(144))));

                tcp_0.ebpf_valid = 1;
                hdr_start += BYTES(160);

                hdr_start = hdr_start_save;
            }
                        tmp = (meta->l4_offset + ((u32)tcp_0.data_offset << 2));                        tmp_0 = /* length() */
pkt_len;                        tmp_1 = (tmp <= tmp_0);                        tmp_2 = tmp_1;/* verify(tmp_2, InvalidTcpHeaderLength) */
            if (!(tmp_2)) {
                ebpf_errorCode = InvalidTcpHeaderLength;
                goto reject;
            }
;
                        meta->has_ports = true;                        meta->src_port = tcp_0.src_port;                        meta->dst_port = tcp_0.dst_port;             goto accept;
        }
        parse_udp: {
            {
                u8* hdr_start_save = hdr_start;
                if ((u8*)ebpf_packetEnd < hdr_start + 8) {
                    ebpf_errorCode = PacketTooShort;
                    goto reject;
                }

                udp_0.src_port = (u16)((load_half(hdr_start, BYTES(0))));
                udp_0.dst_port = (u16)((load_half(hdr_start, BYTES(16))));
                udp_0.length = (u16)((load_half(hdr_start, BYTES(32))));
                udp_0.checksum = (u16)((load_half(hdr_start, BYTES(48))));

                udp_0.ebpf_valid = 1;
                hdr_start += BYTES(64);

                hdr_start = hdr_start_save;
            }
/* verify((udp_0.length >= 8), InvalidUdpLength) */
            if (!((udp_0.length >= 8))) {
                ebpf_errorCode = InvalidUdpLength;
                goto reject;
            }
;
                        meta->has_ports = true;                        meta->src_port = udp_0.src_port;                        meta->dst_port = udp_0.dst_port;             goto accept;
        }
        parse_vlan1: {
/* extract(hdr->vlan1) */
            if ((u8*)ebpf_packetEnd < hdr_start + 4) {
                ebpf_errorCode = PacketTooShort;
                goto reject;
            }

            hdr->vlan1.tci = (u16)((load_half(hdr_start, BYTES(0))));
            hdr->vlan1.ether_type = (u16)((load_half(hdr_start, BYTES(16))));

            hdr->vlan1.ebpf_valid = 1;
            hdr_start += BYTES(32);

;
                        meta->l4_offset = (meta->l4_offset + 4);            u16 select_7;
                        select_7 = hdr->vlan1.ether_type;
            if (select_7 == 0x8100)goto parse_vlan2;
            if (select_7 == 0x88a8)goto parse_vlan2;
            if (select_7 == 0x800)goto parse_ipv4;
            if (select_7 == 0x806)goto parse_arp;
            if (select_7 == 0x86dd)goto parse_ipv6;
            if ((select_7 & 0x0) == (0x0 & 0x0))goto accept;
            else goto reject;
        }
        parse_vlan2: {
/* extract(hdr->vlan2) */
            if ((u8*)ebpf_packetEnd < hdr_start + 4) {
                ebpf_errorCode = PacketTooShort;
                goto reject;
            }

            hdr->vlan2.tci = (u16)((load_half(hdr_start, BYTES(0))));
            hdr->vlan2.ether_type = (u16)((load_half(hdr_start, BYTES(16))));

            hdr->vlan2.ebpf_valid = 1;
            hdr_start += BYTES(32);

;
                        meta->l4_offset = (meta->l4_offset + 4);            u16 select_8;
                        select_8 = hdr->vlan2.ether_type;
            if (select_8 == 0x8100)goto parse_vlan3;
            if (select_8 == 0x88a8)goto parse_vlan3;
            if (select_8 == 0x800)goto parse_ipv4;
            if (select_8 == 0x806)goto parse_arp;
            if (select_8 == 0x86dd)goto parse_ipv6;
            if ((select_8 & 0x0) == (0x0 & 0x0))goto accept;
            else goto reject;
        }
        parse_vlan3: {
/* extract(hdr->vlan3) */
            if ((u8*)ebpf_packetEnd < hdr_start + 4) {
                ebpf_errorCode = PacketTooShort;
                goto reject;
            }

            hdr->vlan3.tci = (u16)((load_half(hdr_start, BYTES(0))));
            hdr->vlan3.ether_type = (u16)((load_half(hdr_start, BYTES(16))));

            hdr->vlan3.ebpf_valid = 1;
            hdr_start += BYTES(32);

;
                        meta->l4_offset = (meta->l4_offset + 4);            u16 select_9;
                        select_9 = hdr->vlan3.ether_type;
            if (select_9 == 0x8100)goto parse_vlan4;
            if (select_9 == 0x88a8)goto parse_vlan4;
            if (select_9 == 0x800)goto parse_ipv4;
            if (select_9 == 0x806)goto parse_arp;
            if (select_9 == 0x86dd)goto parse_ipv6;
            if ((select_9 & 0x0) == (0x0 & 0x0))goto accept;
            else goto reject;
        }
        parse_vlan4: {
/* extract(hdr->vlan4) */
            if ((u8*)ebpf_packetEnd < hdr_start + 4) {
                ebpf_errorCode = PacketTooShort;
                goto reject;
            }

            hdr->vlan4.tci = (u16)((load_half(hdr_start, BYTES(0))));
            hdr->vlan4.ether_type = (u16)((load_half(hdr_start, BYTES(16))));

            hdr->vlan4.ebpf_valid = 1;
            hdr_start += BYTES(32);

;
                        meta->l4_offset = (meta->l4_offset + 4);            u16 select_10;
                        select_10 = hdr->vlan4.ether_type;
            if (select_10 == 0x800)goto parse_ipv4;
            if (select_10 == 0x806)goto parse_arp;
            if (select_10 == 0x86dd)goto parse_ipv6;
            if ((select_10 & 0x0) == (0x0 & 0x0))goto accept;
            else goto reject;
        }
        start: {
/* meta->arp.setInvalid() */
            meta->arp.ebpf_valid = false;
/* meta->nd.setInvalid() */
            meta->nd.ebpf_valid = false;
                        meta->has_addresses = false;                        meta->protocol = 0;                        meta->l4_offset = 14;                        meta->has_ports = false;                        meta->src_port = 0;                        meta->dst_port = 0;                        meta->options_len = 0;/* extract(hdr->ethernet) */
            if ((u8*)ebpf_packetEnd < hdr_start + 14) {
                ebpf_errorCode = PacketTooShort;
                goto reject;
            }

            hdr->ethernet.dst_addr = (u64)((load_dword(hdr_start, BYTES(0)) >> 16) & EBPF_MASK(u64, 48));
            hdr->ethernet.src_addr = (u64)((load_dword(hdr_start, BYTES(48)) >> 16) & EBPF_MASK(u64, 48));
            hdr->ethernet.ether_type = (u16)((load_half(hdr_start, BYTES(96))));

            hdr->ethernet.ebpf_valid = 1;
            hdr_start += BYTES(112);

;
            u16 select_11;
                        select_11 = hdr->ethernet.ether_type;
            if (select_11 == 0x8100)goto parse_vlan1;
            if (select_11 == 0x88a8)goto parse_vlan1;
            if (select_11 == 0x800)goto parse_ipv4;
            if (select_11 == 0x806)goto parse_arp;
            if (select_11 == 0x86dd)goto parse_ipv6;
            if ((select_11 & 0x0) == (0x0 & 0x0))goto accept;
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
        u8 hit;
        u8 match_0;
        struct psa_ingress_output_metadata_t *meta_0;
        u32 egress_port_0;
        {
                        match_0 = false;
            /* eth_dst_0.apply() */
            {
                /* construct key */
                struct ingress_eth_dst_key key = {};
                key.field0 = hdr->ethernet.dst_addr;
                /* value */
                struct ingress_eth_dst_value *value = NULL;
                /* perform lookup */
                value = BPF_MAP_LOOKUP_ELEM(ingress_eth_dst, &key);
                if (value == NULL) {
                    /* miss; find default action */
                    hit = 0;
                    value = BPF_MAP_LOOKUP_ELEM(ingress_eth_dst_defaultAction, &ebpf_zero);
                } else {
                    hit = 1;
                }
                if (value != NULL) {
                    /* run action */
                    switch (value->action) {
                        case INGRESS_ETH_DST_ACT_INGRESS_ETH_DST_MATCH: 
                            {
/* eth_dst_hits_0.count() */
                                __sync_fetch_and_add(&(value->ingress_eth_dst_hits.packets), 1);
;
                            }
                            break;
                        case 0: 
                            {
                            }
                            break;
                        default:
                            return XDP_ABORTED;
                    }
                } else {
                    return XDP_ABORTED;
;
                }
            }
            if (hit) {
                                match_0 = true;            }

            else {
/* eth_src_0.apply() */
                {
                    /* construct key */
                    struct ingress_eth_src_key key = {};
                    key.field0 = hdr->ethernet.src_addr;
                    /* value */
                    struct ingress_eth_src_value *value = NULL;
                    /* perform lookup */
                    value = BPF_MAP_LOOKUP_ELEM(ingress_eth_src, &key);
                    if (value == NULL) {
                        /* miss; find default action */
                        hit = 0;
                        value = BPF_MAP_LOOKUP_ELEM(ingress_eth_src_defaultAction, &ebpf_zero);
                    } else {
                        hit = 1;
                    }
                    if (value != NULL) {
                        /* run action */
                        switch (value->action) {
                            case INGRESS_ETH_SRC_ACT_INGRESS_ETH_SRC_MATCH: 
                                {
/* eth_src_hits_0.count() */
                                    __sync_fetch_and_add(&(value->ingress_eth_src_hits.packets), 1);
;
                                }
                                break;
                            case 0: 
                                {
                                }
                                break;
                            default:
                                return XDP_ABORTED;
                        }
                    } else {
                        return XDP_ABORTED;
;
                    }
                }
                if (hit) {
                                        match_0 = true;                }
            }

            if (!match_0 && meta->has_addresses) {
if (/* hdr->ipv4.isValid() */
                hdr->ipv4.ebpf_valid) {
                                        meta->ipv4_dst = hdr->ipv4.dst_addr;
                                                            meta->ipv4_src = hdr->ipv4.src_addr;
                    /* ipv4_dst_0.apply() */
                    {
                        /* construct key */
                        struct ingress_ipv4_dst_key key = {};
                        key.field0 = meta->ipv4_dst;
                        /* value */
                        struct ingress_ipv4_dst_value *value = NULL;
                        /* perform lookup */
                        value = BPF_MAP_LOOKUP_ELEM(ingress_ipv4_dst, &key);
                        if (value == NULL) {
                            /* miss; find default action */
                            hit = 0;
                            value = BPF_MAP_LOOKUP_ELEM(ingress_ipv4_dst_defaultAction, &ebpf_zero);
                        } else {
                            hit = 1;
                        }
                        if (value != NULL) {
                            /* run action */
                            switch (value->action) {
                                case INGRESS_IPV4_DST_ACT_INGRESS_IPV4_DST_MATCH: 
                                    {
/* ipv4_dst_hits_0.count() */
                                        __sync_fetch_and_add(&(value->ingress_ipv4_dst_hits.packets), 1);
;
                                    }
                                    break;
                                case 0: 
                                    {
                                    }
                                    break;
                                default:
                                    return XDP_ABORTED;
                            }
                        } else {
                            return XDP_ABORTED;
;
                        }
                    }
                    if (hit) {
                                                match_0 = true;                    }

                    else {
/* ipv4_src_0.apply() */
                        {
                            /* construct key */
                            struct ingress_ipv4_src_key key = {};
                            key.field0 = meta->ipv4_src;
                            /* value */
                            struct ingress_ipv4_src_value *value = NULL;
                            /* perform lookup */
                            value = BPF_MAP_LOOKUP_ELEM(ingress_ipv4_src, &key);
                            if (value == NULL) {
                                /* miss; find default action */
                                hit = 0;
                                value = BPF_MAP_LOOKUP_ELEM(ingress_ipv4_src_defaultAction, &ebpf_zero);
                            } else {
                                hit = 1;
                            }
                            if (value != NULL) {
                                /* run action */
                                switch (value->action) {
                                    case INGRESS_IPV4_SRC_ACT_INGRESS_IPV4_SRC_MATCH: 
                                        {
/* ipv4_src_hits_0.count() */
                                            __sync_fetch_and_add(&(value->ingress_ipv4_src_hits.packets), 1);
;
                                        }
                                        break;
                                    case 0: 
                                        {
                                        }
                                        break;
                                    default:
                                        return XDP_ABORTED;
                                }
                            } else {
                                return XDP_ABORTED;
;
                            }
                        }
                        if (hit) {
                                                        match_0 = true;                        }
                    }

                }
                else {
if (/* meta->arp.isValid() */
                    meta->arp.ebpf_valid) {
                                                meta->ipv4_src = meta->arp.sender_ip;
                        /* ipv4_src_0.apply() */
                        {
                            /* construct key */
                            struct ingress_ipv4_src_key key = {};
                            key.field0 = meta->ipv4_src;
                            /* value */
                            struct ingress_ipv4_src_value *value = NULL;
                            /* perform lookup */
                            value = BPF_MAP_LOOKUP_ELEM(ingress_ipv4_src, &key);
                            if (value == NULL) {
                                /* miss; find default action */
                                hit = 0;
                                value = BPF_MAP_LOOKUP_ELEM(ingress_ipv4_src_defaultAction, &ebpf_zero);
                            } else {
                                hit = 1;
                            }
                            if (value != NULL) {
                                /* run action */
                                switch (value->action) {
                                    case INGRESS_IPV4_SRC_ACT_INGRESS_IPV4_SRC_MATCH: 
                                        {
/* ipv4_src_hits_0.count() */
                                            __sync_fetch_and_add(&(value->ingress_ipv4_src_hits.packets), 1);
;
                                        }
                                        break;
                                    case 0: 
                                        {
                                        }
                                        break;
                                    default:
                                        return XDP_ABORTED;
                                }
                            } else {
                                return XDP_ABORTED;
;
                            }
                        }
                        if (hit) {
                                                        match_0 = true;                        }

                        else {
if (meta->arp.op == 1) {
                                                                meta->ipv4_dst = meta->arp.target_ip;
                                /* ipv4_dst_0.apply() */
                                {
                                    /* construct key */
                                    struct ingress_ipv4_dst_key key = {};
                                    key.field0 = meta->ipv4_dst;
                                    /* value */
                                    struct ingress_ipv4_dst_value *value = NULL;
                                    /* perform lookup */
                                    value = BPF_MAP_LOOKUP_ELEM(ingress_ipv4_dst, &key);
                                    if (value == NULL) {
                                        /* miss; find default action */
                                        hit = 0;
                                        value = BPF_MAP_LOOKUP_ELEM(ingress_ipv4_dst_defaultAction, &ebpf_zero);
                                    } else {
                                        hit = 1;
                                    }
                                    if (value != NULL) {
                                        /* run action */
                                        switch (value->action) {
                                            case INGRESS_IPV4_DST_ACT_INGRESS_IPV4_DST_MATCH: 
                                                {
/* ipv4_dst_hits_0.count() */
                                                    __sync_fetch_and_add(&(value->ingress_ipv4_dst_hits.packets), 1);
;
                                                }
                                                break;
                                            case 0: 
                                                {
                                                }
                                                break;
                                            default:
                                                return XDP_ABORTED;
                                        }
                                    } else {
                                        return XDP_ABORTED;
;
                                    }
                                }
                                if (hit) {
                                                                        match_0 = true;                                }

                            }
                            else {
if (meta->arp.op == 2) {
                                                                        meta->ipv4_src = meta->arp.target_ip;
                                    /* ipv4_src_0.apply() */
                                    {
                                        /* construct key */
                                        struct ingress_ipv4_src_key key = {};
                                        key.field0 = meta->ipv4_src;
                                        /* value */
                                        struct ingress_ipv4_src_value *value = NULL;
                                        /* perform lookup */
                                        value = BPF_MAP_LOOKUP_ELEM(ingress_ipv4_src, &key);
                                        if (value == NULL) {
                                            /* miss; find default action */
                                            hit = 0;
                                            value = BPF_MAP_LOOKUP_ELEM(ingress_ipv4_src_defaultAction, &ebpf_zero);
                                        } else {
                                            hit = 1;
                                        }
                                        if (value != NULL) {
                                            /* run action */
                                            switch (value->action) {
                                                case INGRESS_IPV4_SRC_ACT_INGRESS_IPV4_SRC_MATCH: 
                                                    {
/* ipv4_src_hits_0.count() */
                                                        __sync_fetch_and_add(&(value->ingress_ipv4_src_hits.packets), 1);
;
                                                    }
                                                    break;
                                                case 0: 
                                                    {
                                                    }
                                                    break;
                                                default:
                                                    return XDP_ABORTED;
                                            }
                                        } else {
                                            return XDP_ABORTED;
;
                                        }
                                    }
                                    if (hit) {
                                                                                match_0 = true;                                    }

                                }                            }
                        }

                    }
                    else {
if (/* hdr->ipv6.isValid() */
                        hdr->ipv6.ebpf_valid) {
                                                        __builtin_memcpy(&meta->ipv6_dst, &hdr->ipv6.dst_addr, 16);
                                                                                    __builtin_memcpy(&meta->ipv6_src, &hdr->ipv6.src_addr, 16);
                            /* ipv6_dst_0.apply() */
                            {
                                /* construct key */
                                struct ingress_ipv6_dst_key key = {};
                                __builtin_memcpy(&(key.field0[0]), &(meta->ipv6_dst[0]), 16);
                                /* value */
                                struct ingress_ipv6_dst_value *value = NULL;
                                /* perform lookup */
                                value = BPF_MAP_LOOKUP_ELEM(ingress_ipv6_dst, &key);
                                if (value == NULL) {
                                    /* miss; find default action */
                                    hit = 0;
                                    value = BPF_MAP_LOOKUP_ELEM(ingress_ipv6_dst_defaultAction, &ebpf_zero);
                                } else {
                                    hit = 1;
                                }
                                if (value != NULL) {
                                    /* run action */
                                    switch (value->action) {
                                        case INGRESS_IPV6_DST_ACT_INGRESS_IPV6_DST_MATCH: 
                                            {
/* ipv6_dst_hits_0.count() */
                                                __sync_fetch_and_add(&(value->ingress_ipv6_dst_hits.packets), 1);
;
                                            }
                                            break;
                                        case 0: 
                                            {
                                            }
                                            break;
                                        default:
                                            return XDP_ABORTED;
                                    }
                                } else {
                                    return XDP_ABORTED;
;
                                }
                            }
                            if (hit) {
                                                                match_0 = true;                            }

                            else {
/* ipv6_src_0.apply() */
                                {
                                    /* construct key */
                                    struct ingress_ipv6_src_key key = {};
                                    __builtin_memcpy(&(key.field0[0]), &(meta->ipv6_src[0]), 16);
                                    /* value */
                                    struct ingress_ipv6_src_value *value = NULL;
                                    /* perform lookup */
                                    value = BPF_MAP_LOOKUP_ELEM(ingress_ipv6_src, &key);
                                    if (value == NULL) {
                                        /* miss; find default action */
                                        hit = 0;
                                        value = BPF_MAP_LOOKUP_ELEM(ingress_ipv6_src_defaultAction, &ebpf_zero);
                                    } else {
                                        hit = 1;
                                    }
                                    if (value != NULL) {
                                        /* run action */
                                        switch (value->action) {
                                            case INGRESS_IPV6_SRC_ACT_INGRESS_IPV6_SRC_MATCH: 
                                                {
/* ipv6_src_hits_0.count() */
                                                    __sync_fetch_and_add(&(value->ingress_ipv6_src_hits.packets), 1);
;
                                                }
                                                break;
                                            case 0: 
                                                {
                                                }
                                                break;
                                            default:
                                                return XDP_ABORTED;
                                        }
                                    } else {
                                        return XDP_ABORTED;
;
                                    }
                                }
                                if (hit) {
                                                                        match_0 = true;                                }

                                else {
if (/* meta->nd.isValid() */
                                    meta->nd.ebpf_valid) {
if (meta->nd.type == 135) {
                                                                                        __builtin_memcpy(&meta->ipv6_dst, &meta->nd.target, 16);
                                            /* ipv6_dst_0.apply() */
                                            {
                                                /* construct key */
                                                struct ingress_ipv6_dst_key key = {};
                                                __builtin_memcpy(&(key.field0[0]), &(meta->ipv6_dst[0]), 16);
                                                /* value */
                                                struct ingress_ipv6_dst_value *value = NULL;
                                                /* perform lookup */
                                                value = BPF_MAP_LOOKUP_ELEM(ingress_ipv6_dst, &key);
                                                if (value == NULL) {
                                                    /* miss; find default action */
                                                    hit = 0;
                                                    value = BPF_MAP_LOOKUP_ELEM(ingress_ipv6_dst_defaultAction, &ebpf_zero);
                                                } else {
                                                    hit = 1;
                                                }
                                                if (value != NULL) {
                                                    /* run action */
                                                    switch (value->action) {
                                                        case INGRESS_IPV6_DST_ACT_INGRESS_IPV6_DST_MATCH: 
                                                            {
/* ipv6_dst_hits_0.count() */
                                                                __sync_fetch_and_add(&(value->ingress_ipv6_dst_hits.packets), 1);
;
                                                            }
                                                            break;
                                                        case 0: 
                                                            {
                                                            }
                                                            break;
                                                        default:
                                                            return XDP_ABORTED;
                                                    }
                                                } else {
                                                    return XDP_ABORTED;
;
                                                }
                                            }
                                            if (hit) {
                                                                                                match_0 = true;                                            }

                                        }
                                        else {
                                                                                        __builtin_memcpy(&meta->ipv6_src, &meta->nd.target, 16);
                                            /* ipv6_src_0.apply() */
                                            {
                                                /* construct key */
                                                struct ingress_ipv6_src_key key = {};
                                                __builtin_memcpy(&(key.field0[0]), &(meta->ipv6_src[0]), 16);
                                                /* value */
                                                struct ingress_ipv6_src_value *value = NULL;
                                                /* perform lookup */
                                                value = BPF_MAP_LOOKUP_ELEM(ingress_ipv6_src, &key);
                                                if (value == NULL) {
                                                    /* miss; find default action */
                                                    hit = 0;
                                                    value = BPF_MAP_LOOKUP_ELEM(ingress_ipv6_src_defaultAction, &ebpf_zero);
                                                } else {
                                                    hit = 1;
                                                }
                                                if (value != NULL) {
                                                    /* run action */
                                                    switch (value->action) {
                                                        case INGRESS_IPV6_SRC_ACT_INGRESS_IPV6_SRC_MATCH: 
                                                            {
/* ipv6_src_hits_0.count() */
                                                                __sync_fetch_and_add(&(value->ingress_ipv6_src_hits.packets), 1);
;
                                                            }
                                                            break;
                                                        case 0: 
                                                            {
                                                            }
                                                            break;
                                                        default:
                                                            return XDP_ABORTED;
                                                    }
                                                } else {
                                                    return XDP_ABORTED;
;
                                                }
                                            }
                                            if (hit) {
                                                                                                match_0 = true;                                            }

                                        }                                    }
                                }
                            }

                        }                    }
                }
            }

            if (!match_0 && meta->has_ports) {
/* port_dst_0.apply() */
                {
                    /* construct key */
                    struct ingress_port_dst_key key = {};
                    key.field0 = meta->dst_port;
                    key.field1 = meta->protocol;
                    /* value */
                    struct ingress_port_dst_value *value = NULL;
                    /* perform lookup */
                    value = BPF_MAP_LOOKUP_ELEM(ingress_port_dst, &key);
                    if (value == NULL) {
                        /* miss; find default action */
                        hit = 0;
                        value = BPF_MAP_LOOKUP_ELEM(ingress_port_dst_defaultAction, &ebpf_zero);
                    } else {
                        hit = 1;
                    }
                    if (value != NULL) {
                        /* run action */
                        switch (value->action) {
                            case INGRESS_PORT_DST_ACT_INGRESS_PORT_DST_MATCH: 
                                {
/* port_dst_hits_0.count() */
                                    __sync_fetch_and_add(&(value->ingress_port_dst_hits.packets), 1);
;
                                }
                                break;
                            case 0: 
                                {
                                }
                                break;
                            default:
                                return XDP_ABORTED;
                        }
                    } else {
                        return XDP_ABORTED;
;
                    }
                }
                if (hit) {
                                        match_0 = true;                }

                else {
/* port_src_0.apply() */
                    {
                        /* construct key */
                        struct ingress_port_src_key key = {};
                        key.field0 = meta->src_port;
                        key.field1 = meta->protocol;
                        /* value */
                        struct ingress_port_src_value *value = NULL;
                        /* perform lookup */
                        value = BPF_MAP_LOOKUP_ELEM(ingress_port_src, &key);
                        if (value == NULL) {
                            /* miss; find default action */
                            hit = 0;
                            value = BPF_MAP_LOOKUP_ELEM(ingress_port_src_defaultAction, &ebpf_zero);
                        } else {
                            hit = 1;
                        }
                        if (value != NULL) {
                            /* run action */
                            switch (value->action) {
                                case INGRESS_PORT_SRC_ACT_INGRESS_PORT_SRC_MATCH: 
                                    {
/* port_src_hits_0.count() */
                                        __sync_fetch_and_add(&(value->ingress_port_src_hits.packets), 1);
;
                                    }
                                    break;
                                case 0: 
                                    {
                                    }
                                    break;
                                default:
                                    return XDP_ABORTED;
                            }
                        } else {
                            return XDP_ABORTED;
;
                        }
                    }
                    if (hit) {
                                                match_0 = true;                    }
                }
            }

            if (!match_0 && __builtin_memcmp(&istd.parser_error, &NoError, 4)) {
/* verdicts_0.count(0) */
{
                    struct ingress_verdicts_value *value_0;
                    u32 key_0 = 0;
                    value_0 = BPF_MAP_LOOKUP_ELEM(ingress_verdicts, &key_0);
                    if (value_0 != NULL) {
                        __sync_fetch_and_add(&(value_0->bytes), pkt_len);
                        __sync_fetch_and_add(&(value_0->packets), 1);
                    } else {
                    }
                };            }

            else {
if (match_0) {
/* verdicts_0.count(1) */
{
                        struct ingress_verdicts_value *value_1;
                        u32 key_1 = 1;
                        value_1 = BPF_MAP_LOOKUP_ELEM(ingress_verdicts, &key_1);
                        if (value_1 != NULL) {
                            __sync_fetch_and_add(&(value_1->bytes), pkt_len);
                            __sync_fetch_and_add(&(value_1->packets), 1);
                        } else {
                        }
                    };                }

                else {
/* verdicts_0.count(2) */
{
                        struct ingress_verdicts_value *value_2;
                        u32 key_2 = 2;
                        value_2 = BPF_MAP_LOOKUP_ELEM(ingress_verdicts, &key_2);
                        if (value_2 != NULL) {
                            __sync_fetch_and_add(&(value_2->bytes), pkt_len);
                            __sync_fetch_and_add(&(value_2->packets), 1);
                        } else {
                        }
                    };
                    /* send_to_port_0() */
{
                                                meta_0 = ostd;
                                                                        egress_port_0 = 0;
                                                                        meta_0->drop = false;
                                                                        meta_0->multicast_group = 0;
                                                                        meta_0->egress_port = egress_port_0;
                                                                        ostd = meta_0;
                    };
                }            }

        }
    }
    {
{
;
            ;
            ;
            ;
            ;
            ;
            ;
            ;
            ;
            ;
            ;
        }

        if (ostd->clone || ostd->multicast_group != 0 || (!ostd->drop && ostd->egress_port == 0 && !ostd->resubmit && ostd->multicast_group == 0)) {
            struct xdp2tc_metadata xdp2tc_md = {};
            xdp2tc_md.headers = *hdr;
            xdp2tc_md.ostd = *ostd;
            xdp2tc_md.packetOffsetInBits = 8 * PTR_DIFF_BYTES(hdr_start, pkt);
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    if ((void *)((struct ethhdr *) eth + 1) > data_end) {
        return XDP_ABORTED;
    }
    xdp2tc_md.pkt_ether_type = eth->h_proto;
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
        if (hdr->ethernet.ebpf_valid) {
            outHeaderLength += 112;
        }
        if (hdr->vlan1.ebpf_valid) {
            outHeaderLength += 32;
        }
        if (hdr->vlan2.ebpf_valid) {
            outHeaderLength += 32;
        }
        if (hdr->vlan3.ebpf_valid) {
            outHeaderLength += 32;
        }
        if (hdr->vlan4.ebpf_valid) {
            outHeaderLength += 32;
        }
        if (hdr->ipv4.ebpf_valid) {
            outHeaderLength += 160;
        }
        if (hdr->ipv4_options_32.ebpf_valid) {
            outHeaderLength += 256;
        }
        if (hdr->ipv4_options_16.ebpf_valid) {
            outHeaderLength += 128;
        }
        if (hdr->ipv4_options_8.ebpf_valid) {
            outHeaderLength += 64;
        }
        if (hdr->ipv4_options_4.ebpf_valid) {
            outHeaderLength += 32;
        }
        if (hdr->ipv6.ebpf_valid) {
            outHeaderLength += 320;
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
        if (hdr->ethernet.ebpf_valid) {
            if ((u8*)ebpf_packetEnd < hdr_start + BYTES(112)) {
                return XDP_ABORTED;
            }
            
            hdr->ethernet.dst_addr = htonll(hdr->ethernet.dst_addr << 16);
            ebpf_byte = ((char*)(&hdr->ethernet.dst_addr))[0];
            write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ethernet.dst_addr))[1];
            write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ethernet.dst_addr))[2];
            write_byte(hdr_start, BYTES(0) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ethernet.dst_addr))[3];
            write_byte(hdr_start, BYTES(0) + 3, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ethernet.dst_addr))[4];
            write_byte(hdr_start, BYTES(0) + 4, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ethernet.dst_addr))[5];
            write_byte(hdr_start, BYTES(0) + 5, (ebpf_byte));

            hdr->ethernet.src_addr = htonll(hdr->ethernet.src_addr << 16);
            ebpf_byte = ((char*)(&hdr->ethernet.src_addr))[0];
            write_byte(hdr_start, BYTES(48) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ethernet.src_addr))[1];
            write_byte(hdr_start, BYTES(48) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ethernet.src_addr))[2];
            write_byte(hdr_start, BYTES(48) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ethernet.src_addr))[3];
            write_byte(hdr_start, BYTES(48) + 3, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ethernet.src_addr))[4];
            write_byte(hdr_start, BYTES(48) + 4, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ethernet.src_addr))[5];
            write_byte(hdr_start, BYTES(48) + 5, (ebpf_byte));

            hdr->ethernet.ether_type = bpf_htons(hdr->ethernet.ether_type);
            ebpf_byte = ((char*)(&hdr->ethernet.ether_type))[0];
            write_byte(hdr_start, BYTES(96) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ethernet.ether_type))[1];
            write_byte(hdr_start, BYTES(96) + 1, (ebpf_byte));

            hdr_start += BYTES(112);
        }
        if (hdr->vlan1.ebpf_valid) {
            if ((u8*)ebpf_packetEnd < hdr_start + BYTES(32)) {
                return XDP_ABORTED;
            }
            
            hdr->vlan1.tci = bpf_htons(hdr->vlan1.tci);
            ebpf_byte = ((char*)(&hdr->vlan1.tci))[0];
            write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->vlan1.tci))[1];
            write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));

            hdr->vlan1.ether_type = bpf_htons(hdr->vlan1.ether_type);
            ebpf_byte = ((char*)(&hdr->vlan1.ether_type))[0];
            write_byte(hdr_start, BYTES(16) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->vlan1.ether_type))[1];
            write_byte(hdr_start, BYTES(16) + 1, (ebpf_byte));

            hdr_start += BYTES(32);
        }
        if (hdr->vlan2.ebpf_valid) {
            if ((u8*)ebpf_packetEnd < hdr_start + BYTES(32)) {
                return XDP_ABORTED;
            }
            
            hdr->vlan2.tci = bpf_htons(hdr->vlan2.tci);
            ebpf_byte = ((char*)(&hdr->vlan2.tci))[0];
            write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->vlan2.tci))[1];
            write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));

            hdr->vlan2.ether_type = bpf_htons(hdr->vlan2.ether_type);
            ebpf_byte = ((char*)(&hdr->vlan2.ether_type))[0];
            write_byte(hdr_start, BYTES(16) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->vlan2.ether_type))[1];
            write_byte(hdr_start, BYTES(16) + 1, (ebpf_byte));

            hdr_start += BYTES(32);
        }
        if (hdr->vlan3.ebpf_valid) {
            if ((u8*)ebpf_packetEnd < hdr_start + BYTES(32)) {
                return XDP_ABORTED;
            }
            
            hdr->vlan3.tci = bpf_htons(hdr->vlan3.tci);
            ebpf_byte = ((char*)(&hdr->vlan3.tci))[0];
            write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->vlan3.tci))[1];
            write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));

            hdr->vlan3.ether_type = bpf_htons(hdr->vlan3.ether_type);
            ebpf_byte = ((char*)(&hdr->vlan3.ether_type))[0];
            write_byte(hdr_start, BYTES(16) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->vlan3.ether_type))[1];
            write_byte(hdr_start, BYTES(16) + 1, (ebpf_byte));

            hdr_start += BYTES(32);
        }
        if (hdr->vlan4.ebpf_valid) {
            if ((u8*)ebpf_packetEnd < hdr_start + BYTES(32)) {
                return XDP_ABORTED;
            }
            
            hdr->vlan4.tci = bpf_htons(hdr->vlan4.tci);
            ebpf_byte = ((char*)(&hdr->vlan4.tci))[0];
            write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->vlan4.tci))[1];
            write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));

            hdr->vlan4.ether_type = bpf_htons(hdr->vlan4.ether_type);
            ebpf_byte = ((char*)(&hdr->vlan4.ether_type))[0];
            write_byte(hdr_start, BYTES(16) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->vlan4.ether_type))[1];
            write_byte(hdr_start, BYTES(16) + 1, (ebpf_byte));

            hdr_start += BYTES(32);
        }
        if (hdr->ipv4.ebpf_valid) {
            if ((u8*)ebpf_packetEnd < hdr_start + BYTES(160)) {
                return XDP_ABORTED;
            }
            
            ebpf_byte = ((char*)(&hdr->ipv4.version))[0];
            write_partial_ex(hdr_start + BYTES(0) + 0, 4, 4, (ebpf_byte >> 0));

            ebpf_byte = ((char*)(&hdr->ipv4.ihl))[0];
            write_partial_ex(hdr_start + BYTES(4) + 0, 4, 0, (ebpf_byte >> 0));

            ebpf_byte = ((char*)(&hdr->ipv4.tos))[0];
            write_byte(hdr_start, BYTES(8) + 0, (ebpf_byte));

            hdr->ipv4.len = bpf_htons(hdr->ipv4.len);
            ebpf_byte = ((char*)(&hdr->ipv4.len))[0];
            write_byte(hdr_start, BYTES(16) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4.len))[1];
            write_byte(hdr_start, BYTES(16) + 1, (ebpf_byte));

            hdr->ipv4.identification = bpf_htons(hdr->ipv4.identification);
            ebpf_byte = ((char*)(&hdr->ipv4.identification))[0];
            write_byte(hdr_start, BYTES(32) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4.identification))[1];
            write_byte(hdr_start, BYTES(32) + 1, (ebpf_byte));

            ebpf_byte = ((char*)(&hdr->ipv4.flags))[0];
            write_partial_ex(hdr_start + BYTES(48) + 0, 3, 5, (ebpf_byte >> 0));

            hdr->ipv4.frag_offset = bpf_htons(hdr->ipv4.frag_offset << 3);
            ebpf_byte = ((char*)(&hdr->ipv4.frag_offset))[0];
            write_partial_ex(hdr_start + BYTES(51) + 0, 5, 0, (ebpf_byte >> 3));
            write_partial_ex(hdr_start + BYTES(51) + 0 + 1, 3, 5, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4.frag_offset))[1];
            write_partial_ex(hdr_start + BYTES(51) + 1, 5, 0, (ebpf_byte >> 3));

            ebpf_byte = ((char*)(&hdr->ipv4.ttl))[0];
            write_byte(hdr_start, BYTES(64) + 0, (ebpf_byte));

            ebpf_byte = ((char*)(&hdr->ipv4.protocol))[0];
            write_byte(hdr_start, BYTES(72) + 0, (ebpf_byte));

            hdr->ipv4.hdr_checksum = bpf_htons(hdr->ipv4.hdr_checksum);
            ebpf_byte = ((char*)(&hdr->ipv4.hdr_checksum))[0];
            write_byte(hdr_start, BYTES(80) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4.hdr_checksum))[1];
            write_byte(hdr_start, BYTES(80) + 1, (ebpf_byte));

            hdr->ipv4.src_addr = htonl(hdr->ipv4.src_addr);
            ebpf_byte = ((char*)(&hdr->ipv4.src_addr))[0];
            write_byte(hdr_start, BYTES(96) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4.src_addr))[1];
            write_byte(hdr_start, BYTES(96) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4.src_addr))[2];
            write_byte(hdr_start, BYTES(96) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4.src_addr))[3];
            write_byte(hdr_start, BYTES(96) + 3, (ebpf_byte));

            hdr->ipv4.dst_addr = htonl(hdr->ipv4.dst_addr);
            ebpf_byte = ((char*)(&hdr->ipv4.dst_addr))[0];
            write_byte(hdr_start, BYTES(128) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4.dst_addr))[1];
            write_byte(hdr_start, BYTES(128) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4.dst_addr))[2];
            write_byte(hdr_start, BYTES(128) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4.dst_addr))[3];
            write_byte(hdr_start, BYTES(128) + 3, (ebpf_byte));

            hdr_start += BYTES(160);
        }
        if (hdr->ipv4_options_32.ebpf_valid) {
            if ((u8*)ebpf_packetEnd < hdr_start + BYTES(256)) {
                return XDP_ABORTED;
            }
            
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[0];
            write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[1];
            write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[2];
            write_byte(hdr_start, BYTES(0) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[3];
            write_byte(hdr_start, BYTES(0) + 3, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[4];
            write_byte(hdr_start, BYTES(0) + 4, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[5];
            write_byte(hdr_start, BYTES(0) + 5, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[6];
            write_byte(hdr_start, BYTES(0) + 6, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[7];
            write_byte(hdr_start, BYTES(0) + 7, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[8];
            write_byte(hdr_start, BYTES(0) + 8, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[9];
            write_byte(hdr_start, BYTES(0) + 9, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[10];
            write_byte(hdr_start, BYTES(0) + 10, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[11];
            write_byte(hdr_start, BYTES(0) + 11, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[12];
            write_byte(hdr_start, BYTES(0) + 12, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[13];
            write_byte(hdr_start, BYTES(0) + 13, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[14];
            write_byte(hdr_start, BYTES(0) + 14, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[15];
            write_byte(hdr_start, BYTES(0) + 15, (ebpf_byte));

            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[0];
            write_byte(hdr_start, BYTES(128) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[1];
            write_byte(hdr_start, BYTES(128) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[2];
            write_byte(hdr_start, BYTES(128) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[3];
            write_byte(hdr_start, BYTES(128) + 3, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[4];
            write_byte(hdr_start, BYTES(128) + 4, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[5];
            write_byte(hdr_start, BYTES(128) + 5, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[6];
            write_byte(hdr_start, BYTES(128) + 6, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[7];
            write_byte(hdr_start, BYTES(128) + 7, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[8];
            write_byte(hdr_start, BYTES(128) + 8, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[9];
            write_byte(hdr_start, BYTES(128) + 9, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[10];
            write_byte(hdr_start, BYTES(128) + 10, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[11];
            write_byte(hdr_start, BYTES(128) + 11, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[12];
            write_byte(hdr_start, BYTES(128) + 12, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[13];
            write_byte(hdr_start, BYTES(128) + 13, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[14];
            write_byte(hdr_start, BYTES(128) + 14, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[15];
            write_byte(hdr_start, BYTES(128) + 15, (ebpf_byte));

            hdr_start += BYTES(256);
        }
        if (hdr->ipv4_options_16.ebpf_valid) {
            if ((u8*)ebpf_packetEnd < hdr_start + BYTES(128)) {
                return XDP_ABORTED;
            }
            
            ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[0];
            write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[1];
            write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[2];
            write_byte(hdr_start, BYTES(0) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[3];
            write_byte(hdr_start, BYTES(0) + 3, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[4];
            write_byte(hdr_start, BYTES(0) + 4, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[5];
            write_byte(hdr_start, BYTES(0) + 5, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[6];
            write_byte(hdr_start, BYTES(0) + 6, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[7];
            write_byte(hdr_start, BYTES(0) + 7, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[8];
            write_byte(hdr_start, BYTES(0) + 8, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[9];
            write_byte(hdr_start, BYTES(0) + 9, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[10];
            write_byte(hdr_start, BYTES(0) + 10, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[11];
            write_byte(hdr_start, BYTES(0) + 11, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[12];
            write_byte(hdr_start, BYTES(0) + 12, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[13];
            write_byte(hdr_start, BYTES(0) + 13, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[14];
            write_byte(hdr_start, BYTES(0) + 14, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[15];
            write_byte(hdr_start, BYTES(0) + 15, (ebpf_byte));

            hdr_start += BYTES(128);
        }
        if (hdr->ipv4_options_8.ebpf_valid) {
            if ((u8*)ebpf_packetEnd < hdr_start + BYTES(64)) {
                return XDP_ABORTED;
            }
            
            hdr->ipv4_options_8.data1 = htonl(hdr->ipv4_options_8.data1);
            ebpf_byte = ((char*)(&hdr->ipv4_options_8.data1))[0];
            write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_8.data1))[1];
            write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_8.data1))[2];
            write_byte(hdr_start, BYTES(0) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_8.data1))[3];
            write_byte(hdr_start, BYTES(0) + 3, (ebpf_byte));

            hdr->ipv4_options_8.data2 = htonl(hdr->ipv4_options_8.data2);
            ebpf_byte = ((char*)(&hdr->ipv4_options_8.data2))[0];
            write_byte(hdr_start, BYTES(32) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_8.data2))[1];
            write_byte(hdr_start, BYTES(32) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_8.data2))[2];
            write_byte(hdr_start, BYTES(32) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_8.data2))[3];
            write_byte(hdr_start, BYTES(32) + 3, (ebpf_byte));

            hdr_start += BYTES(64);
        }
        if (hdr->ipv4_options_4.ebpf_valid) {
            if ((u8*)ebpf_packetEnd < hdr_start + BYTES(32)) {
                return XDP_ABORTED;
            }
            
            hdr->ipv4_options_4.data = htonl(hdr->ipv4_options_4.data);
            ebpf_byte = ((char*)(&hdr->ipv4_options_4.data))[0];
            write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_4.data))[1];
            write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_4.data))[2];
            write_byte(hdr_start, BYTES(0) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv4_options_4.data))[3];
            write_byte(hdr_start, BYTES(0) + 3, (ebpf_byte));

            hdr_start += BYTES(32);
        }
        if (hdr->ipv6.ebpf_valid) {
            if ((u8*)ebpf_packetEnd < hdr_start + BYTES(320)) {
                return XDP_ABORTED;
            }
            
            hdr->ipv6.version_class_label = htonl(hdr->ipv6.version_class_label);
            ebpf_byte = ((char*)(&hdr->ipv6.version_class_label))[0];
            write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.version_class_label))[1];
            write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.version_class_label))[2];
            write_byte(hdr_start, BYTES(0) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.version_class_label))[3];
            write_byte(hdr_start, BYTES(0) + 3, (ebpf_byte));

            hdr->ipv6.len = bpf_htons(hdr->ipv6.len);
            ebpf_byte = ((char*)(&hdr->ipv6.len))[0];
            write_byte(hdr_start, BYTES(32) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.len))[1];
            write_byte(hdr_start, BYTES(32) + 1, (ebpf_byte));

            ebpf_byte = ((char*)(&hdr->ipv6.next_header))[0];
            write_byte(hdr_start, BYTES(48) + 0, (ebpf_byte));

            ebpf_byte = ((char*)(&hdr->ipv6.hop_limit))[0];
            write_byte(hdr_start, BYTES(56) + 0, (ebpf_byte));

            ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[0];
            write_byte(hdr_start, BYTES(64) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[1];
            write_byte(hdr_start, BYTES(64) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[2];
            write_byte(hdr_start, BYTES(64) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[3];
            write_byte(hdr_start, BYTES(64) + 3, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[4];
            write_byte(hdr_start, BYTES(64) + 4, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[5];
            write_byte(hdr_start, BYTES(64) + 5, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[6];
            write_byte(hdr_start, BYTES(64) + 6, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[7];
            write_byte(hdr_start, BYTES(64) + 7, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[8];
            write_byte(hdr_start, BYTES(64) + 8, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[9];
            write_byte(hdr_start, BYTES(64) + 9, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[10];
            write_byte(hdr_start, BYTES(64) + 10, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[11];
            write_byte(hdr_start, BYTES(64) + 11, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[12];
            write_byte(hdr_start, BYTES(64) + 12, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[13];
            write_byte(hdr_start, BYTES(64) + 13, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[14];
            write_byte(hdr_start, BYTES(64) + 14, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[15];
            write_byte(hdr_start, BYTES(64) + 15, (ebpf_byte));

            ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[0];
            write_byte(hdr_start, BYTES(192) + 0, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[1];
            write_byte(hdr_start, BYTES(192) + 1, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[2];
            write_byte(hdr_start, BYTES(192) + 2, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[3];
            write_byte(hdr_start, BYTES(192) + 3, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[4];
            write_byte(hdr_start, BYTES(192) + 4, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[5];
            write_byte(hdr_start, BYTES(192) + 5, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[6];
            write_byte(hdr_start, BYTES(192) + 6, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[7];
            write_byte(hdr_start, BYTES(192) + 7, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[8];
            write_byte(hdr_start, BYTES(192) + 8, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[9];
            write_byte(hdr_start, BYTES(192) + 9, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[10];
            write_byte(hdr_start, BYTES(192) + 10, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[11];
            write_byte(hdr_start, BYTES(192) + 11, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[12];
            write_byte(hdr_start, BYTES(192) + 12, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[13];
            write_byte(hdr_start, BYTES(192) + 13, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[14];
            write_byte(hdr_start, BYTES(192) + 14, (ebpf_byte));
            ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[15];
            write_byte(hdr_start, BYTES(192) + 15, (ebpf_byte));

            hdr_start += BYTES(320);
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
    struct headers_t *hdr;
    int ret = -1;
    #pragma clang loop unroll(disable)
    for (int i = 0; i < 4; i++) {
        ostd.resubmit = 0;
        ret = process(skb, (struct headers_t *) hdr, &ostd, compiler_meta__, &resubmit_meta);
        if (ostd.drop == 1 || ostd.resubmit == 0) {
            break;
        }
    }
    if (ret != -1) {
        return ret;
    }
    return bpf_redirect_map(&tx_port, ostd.egress_port%DEVMAP_SIZE, 0);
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
    if ((void *)(long)skb->data + sizeof(struct ethhdr) > (void *)(long)skb->data_end) {
        return TC_ACT_SHOT;
    }
    u64 ebpf_origDstMac = load_dword((void *)(long)skb->data, 0) >> 16;
    compiler_meta__->mark = 153;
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
        void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    if (((char *) data + sizeof(struct ethhdr) + sizeof(struct xdp2tc_metadata)) > (char *) data_end) {
        return TC_ACT_SHOT;
    }
    struct xdp2tc_metadata xdp2tc_md = {};
    bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &xdp2tc_md, sizeof(struct xdp2tc_metadata));
        __u16 *ether_type = (__u16 *) ((void *) (long)skb->data + 12);
    if ((void *) ((__u16 *) ether_type + 1) >     (void *) (long) skb->data_end) {
        return TC_ACT_SHOT;
    }
    *ether_type = xdp2tc_md.pkt_ether_type;
    struct psa_ingress_output_metadata_t ostd = xdp2tc_md.ostd;
        struct headers_t *hdr;
    hdr = &(xdp2tc_md.headers);
    hdr_start = (u8*)pkt + BYTES(xdp2tc_md.packetOffsetInBits);
    int ret = bpf_skb_adjust_room(skb, -(int)sizeof(struct xdp2tc_metadata), 1, 0);
    if (ret) {
        return XDP_ABORTED;
    }
    
    if (ostd.clone) {
        do_packet_clones(skb, &clone_session_tbl, ostd.clone_session_id, CLONE_I2E, 1);
    }
    int outHeaderLength = 0;
    if (hdr->ethernet.ebpf_valid) {
        outHeaderLength += 112;
    }
    if (hdr->vlan1.ebpf_valid) {
        outHeaderLength += 32;
    }
    if (hdr->vlan2.ebpf_valid) {
        outHeaderLength += 32;
    }
    if (hdr->vlan3.ebpf_valid) {
        outHeaderLength += 32;
    }
    if (hdr->vlan4.ebpf_valid) {
        outHeaderLength += 32;
    }
    if (hdr->ipv4.ebpf_valid) {
        outHeaderLength += 160;
    }
    if (hdr->ipv4_options_32.ebpf_valid) {
        outHeaderLength += 256;
    }
    if (hdr->ipv4_options_16.ebpf_valid) {
        outHeaderLength += 128;
    }
    if (hdr->ipv4_options_8.ebpf_valid) {
        outHeaderLength += 64;
    }
    if (hdr->ipv4_options_4.ebpf_valid) {
        outHeaderLength += 32;
    }
    if (hdr->ipv6.ebpf_valid) {
        outHeaderLength += 320;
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
    if (hdr->ethernet.ebpf_valid) {
        if ((u8*)ebpf_packetEnd < hdr_start + BYTES(112)) {
            return XDP_ABORTED;
        }
        
        hdr->ethernet.dst_addr = htonll(hdr->ethernet.dst_addr << 16);
        ebpf_byte = ((char*)(&hdr->ethernet.dst_addr))[0];
        write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ethernet.dst_addr))[1];
        write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ethernet.dst_addr))[2];
        write_byte(hdr_start, BYTES(0) + 2, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ethernet.dst_addr))[3];
        write_byte(hdr_start, BYTES(0) + 3, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ethernet.dst_addr))[4];
        write_byte(hdr_start, BYTES(0) + 4, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ethernet.dst_addr))[5];
        write_byte(hdr_start, BYTES(0) + 5, (ebpf_byte));

        hdr->ethernet.src_addr = htonll(hdr->ethernet.src_addr << 16);
        ebpf_byte = ((char*)(&hdr->ethernet.src_addr))[0];
        write_byte(hdr_start, BYTES(48) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ethernet.src_addr))[1];
        write_byte(hdr_start, BYTES(48) + 1, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ethernet.src_addr))[2];
        write_byte(hdr_start, BYTES(48) + 2, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ethernet.src_addr))[3];
        write_byte(hdr_start, BYTES(48) + 3, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ethernet.src_addr))[4];
        write_byte(hdr_start, BYTES(48) + 4, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ethernet.src_addr))[5];
        write_byte(hdr_start, BYTES(48) + 5, (ebpf_byte));

        hdr->ethernet.ether_type = bpf_htons(hdr->ethernet.ether_type);
        ebpf_byte = ((char*)(&hdr->ethernet.ether_type))[0];
        write_byte(hdr_start, BYTES(96) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ethernet.ether_type))[1];
        write_byte(hdr_start, BYTES(96) + 1, (ebpf_byte));

        hdr_start += BYTES(112);
    }
    if (hdr->vlan1.ebpf_valid) {
        if ((u8*)ebpf_packetEnd < hdr_start + BYTES(32)) {
            return XDP_ABORTED;
        }
        
        hdr->vlan1.tci = bpf_htons(hdr->vlan1.tci);
        ebpf_byte = ((char*)(&hdr->vlan1.tci))[0];
        write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->vlan1.tci))[1];
        write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));

        hdr->vlan1.ether_type = bpf_htons(hdr->vlan1.ether_type);
        ebpf_byte = ((char*)(&hdr->vlan1.ether_type))[0];
        write_byte(hdr_start, BYTES(16) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->vlan1.ether_type))[1];
        write_byte(hdr_start, BYTES(16) + 1, (ebpf_byte));

        hdr_start += BYTES(32);
    }
    if (hdr->vlan2.ebpf_valid) {
        if ((u8*)ebpf_packetEnd < hdr_start + BYTES(32)) {
            return XDP_ABORTED;
        }
        
        hdr->vlan2.tci = bpf_htons(hdr->vlan2.tci);
        ebpf_byte = ((char*)(&hdr->vlan2.tci))[0];
        write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->vlan2.tci))[1];
        write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));

        hdr->vlan2.ether_type = bpf_htons(hdr->vlan2.ether_type);
        ebpf_byte = ((char*)(&hdr->vlan2.ether_type))[0];
        write_byte(hdr_start, BYTES(16) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->vlan2.ether_type))[1];
        write_byte(hdr_start, BYTES(16) + 1, (ebpf_byte));

        hdr_start += BYTES(32);
    }
    if (hdr->vlan3.ebpf_valid) {
        if ((u8*)ebpf_packetEnd < hdr_start + BYTES(32)) {
            return XDP_ABORTED;
        }
        
        hdr->vlan3.tci = bpf_htons(hdr->vlan3.tci);
        ebpf_byte = ((char*)(&hdr->vlan3.tci))[0];
        write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->vlan3.tci))[1];
        write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));

        hdr->vlan3.ether_type = bpf_htons(hdr->vlan3.ether_type);
        ebpf_byte = ((char*)(&hdr->vlan3.ether_type))[0];
        write_byte(hdr_start, BYTES(16) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->vlan3.ether_type))[1];
        write_byte(hdr_start, BYTES(16) + 1, (ebpf_byte));

        hdr_start += BYTES(32);
    }
    if (hdr->vlan4.ebpf_valid) {
        if ((u8*)ebpf_packetEnd < hdr_start + BYTES(32)) {
            return XDP_ABORTED;
        }
        
        hdr->vlan4.tci = bpf_htons(hdr->vlan4.tci);
        ebpf_byte = ((char*)(&hdr->vlan4.tci))[0];
        write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->vlan4.tci))[1];
        write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));

        hdr->vlan4.ether_type = bpf_htons(hdr->vlan4.ether_type);
        ebpf_byte = ((char*)(&hdr->vlan4.ether_type))[0];
        write_byte(hdr_start, BYTES(16) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->vlan4.ether_type))[1];
        write_byte(hdr_start, BYTES(16) + 1, (ebpf_byte));

        hdr_start += BYTES(32);
    }
    if (hdr->ipv4.ebpf_valid) {
        if ((u8*)ebpf_packetEnd < hdr_start + BYTES(160)) {
            return XDP_ABORTED;
        }
        
        ebpf_byte = ((char*)(&hdr->ipv4.version))[0];
        write_partial_ex(hdr_start + BYTES(0) + 0, 4, 4, (ebpf_byte >> 0));

        ebpf_byte = ((char*)(&hdr->ipv4.ihl))[0];
        write_partial_ex(hdr_start + BYTES(4) + 0, 4, 0, (ebpf_byte >> 0));

        ebpf_byte = ((char*)(&hdr->ipv4.tos))[0];
        write_byte(hdr_start, BYTES(8) + 0, (ebpf_byte));

        hdr->ipv4.len = bpf_htons(hdr->ipv4.len);
        ebpf_byte = ((char*)(&hdr->ipv4.len))[0];
        write_byte(hdr_start, BYTES(16) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4.len))[1];
        write_byte(hdr_start, BYTES(16) + 1, (ebpf_byte));

        hdr->ipv4.identification = bpf_htons(hdr->ipv4.identification);
        ebpf_byte = ((char*)(&hdr->ipv4.identification))[0];
        write_byte(hdr_start, BYTES(32) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4.identification))[1];
        write_byte(hdr_start, BYTES(32) + 1, (ebpf_byte));

        ebpf_byte = ((char*)(&hdr->ipv4.flags))[0];
        write_partial_ex(hdr_start + BYTES(48) + 0, 3, 5, (ebpf_byte >> 0));

        hdr->ipv4.frag_offset = bpf_htons(hdr->ipv4.frag_offset << 3);
        ebpf_byte = ((char*)(&hdr->ipv4.frag_offset))[0];
        write_partial_ex(hdr_start + BYTES(51) + 0, 5, 0, (ebpf_byte >> 3));
        write_partial_ex(hdr_start + BYTES(51) + 0 + 1, 3, 5, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4.frag_offset))[1];
        write_partial_ex(hdr_start + BYTES(51) + 1, 5, 0, (ebpf_byte >> 3));

        ebpf_byte = ((char*)(&hdr->ipv4.ttl))[0];
        write_byte(hdr_start, BYTES(64) + 0, (ebpf_byte));

        ebpf_byte = ((char*)(&hdr->ipv4.protocol))[0];
        write_byte(hdr_start, BYTES(72) + 0, (ebpf_byte));

        hdr->ipv4.hdr_checksum = bpf_htons(hdr->ipv4.hdr_checksum);
        ebpf_byte = ((char*)(&hdr->ipv4.hdr_checksum))[0];
        write_byte(hdr_start, BYTES(80) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4.hdr_checksum))[1];
        write_byte(hdr_start, BYTES(80) + 1, (ebpf_byte));

        hdr->ipv4.src_addr = htonl(hdr->ipv4.src_addr);
        ebpf_byte = ((char*)(&hdr->ipv4.src_addr))[0];
        write_byte(hdr_start, BYTES(96) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4.src_addr))[1];
        write_byte(hdr_start, BYTES(96) + 1, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4.src_addr))[2];
        write_byte(hdr_start, BYTES(96) + 2, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4.src_addr))[3];
        write_byte(hdr_start, BYTES(96) + 3, (ebpf_byte));

        hdr->ipv4.dst_addr = htonl(hdr->ipv4.dst_addr);
        ebpf_byte = ((char*)(&hdr->ipv4.dst_addr))[0];
        write_byte(hdr_start, BYTES(128) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4.dst_addr))[1];
        write_byte(hdr_start, BYTES(128) + 1, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4.dst_addr))[2];
        write_byte(hdr_start, BYTES(128) + 2, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4.dst_addr))[3];
        write_byte(hdr_start, BYTES(128) + 3, (ebpf_byte));

        hdr_start += BYTES(160);
    }
    if (hdr->ipv4_options_32.ebpf_valid) {
        if ((u8*)ebpf_packetEnd < hdr_start + BYTES(256)) {
            return XDP_ABORTED;
        }
        
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[0];
        write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[1];
        write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[2];
        write_byte(hdr_start, BYTES(0) + 2, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[3];
        write_byte(hdr_start, BYTES(0) + 3, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[4];
        write_byte(hdr_start, BYTES(0) + 4, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[5];
        write_byte(hdr_start, BYTES(0) + 5, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[6];
        write_byte(hdr_start, BYTES(0) + 6, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[7];
        write_byte(hdr_start, BYTES(0) + 7, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[8];
        write_byte(hdr_start, BYTES(0) + 8, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[9];
        write_byte(hdr_start, BYTES(0) + 9, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[10];
        write_byte(hdr_start, BYTES(0) + 10, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[11];
        write_byte(hdr_start, BYTES(0) + 11, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[12];
        write_byte(hdr_start, BYTES(0) + 12, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[13];
        write_byte(hdr_start, BYTES(0) + 13, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[14];
        write_byte(hdr_start, BYTES(0) + 14, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data1))[15];
        write_byte(hdr_start, BYTES(0) + 15, (ebpf_byte));

        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[0];
        write_byte(hdr_start, BYTES(128) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[1];
        write_byte(hdr_start, BYTES(128) + 1, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[2];
        write_byte(hdr_start, BYTES(128) + 2, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[3];
        write_byte(hdr_start, BYTES(128) + 3, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[4];
        write_byte(hdr_start, BYTES(128) + 4, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[5];
        write_byte(hdr_start, BYTES(128) + 5, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[6];
        write_byte(hdr_start, BYTES(128) + 6, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[7];
        write_byte(hdr_start, BYTES(128) + 7, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[8];
        write_byte(hdr_start, BYTES(128) + 8, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[9];
        write_byte(hdr_start, BYTES(128) + 9, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[10];
        write_byte(hdr_start, BYTES(128) + 10, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[11];
        write_byte(hdr_start, BYTES(128) + 11, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[12];
        write_byte(hdr_start, BYTES(128) + 12, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[13];
        write_byte(hdr_start, BYTES(128) + 13, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[14];
        write_byte(hdr_start, BYTES(128) + 14, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_32.data2))[15];
        write_byte(hdr_start, BYTES(128) + 15, (ebpf_byte));

        hdr_start += BYTES(256);
    }
    if (hdr->ipv4_options_16.ebpf_valid) {
        if ((u8*)ebpf_packetEnd < hdr_start + BYTES(128)) {
            return XDP_ABORTED;
        }
        
        ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[0];
        write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[1];
        write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[2];
        write_byte(hdr_start, BYTES(0) + 2, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[3];
        write_byte(hdr_start, BYTES(0) + 3, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[4];
        write_byte(hdr_start, BYTES(0) + 4, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[5];
        write_byte(hdr_start, BYTES(0) + 5, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[6];
        write_byte(hdr_start, BYTES(0) + 6, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[7];
        write_byte(hdr_start, BYTES(0) + 7, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[8];
        write_byte(hdr_start, BYTES(0) + 8, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[9];
        write_byte(hdr_start, BYTES(0) + 9, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[10];
        write_byte(hdr_start, BYTES(0) + 10, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[11];
        write_byte(hdr_start, BYTES(0) + 11, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[12];
        write_byte(hdr_start, BYTES(0) + 12, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[13];
        write_byte(hdr_start, BYTES(0) + 13, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[14];
        write_byte(hdr_start, BYTES(0) + 14, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_16.data))[15];
        write_byte(hdr_start, BYTES(0) + 15, (ebpf_byte));

        hdr_start += BYTES(128);
    }
    if (hdr->ipv4_options_8.ebpf_valid) {
        if ((u8*)ebpf_packetEnd < hdr_start + BYTES(64)) {
            return XDP_ABORTED;
        }
        
        hdr->ipv4_options_8.data1 = htonl(hdr->ipv4_options_8.data1);
        ebpf_byte = ((char*)(&hdr->ipv4_options_8.data1))[0];
        write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_8.data1))[1];
        write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_8.data1))[2];
        write_byte(hdr_start, BYTES(0) + 2, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_8.data1))[3];
        write_byte(hdr_start, BYTES(0) + 3, (ebpf_byte));

        hdr->ipv4_options_8.data2 = htonl(hdr->ipv4_options_8.data2);
        ebpf_byte = ((char*)(&hdr->ipv4_options_8.data2))[0];
        write_byte(hdr_start, BYTES(32) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_8.data2))[1];
        write_byte(hdr_start, BYTES(32) + 1, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_8.data2))[2];
        write_byte(hdr_start, BYTES(32) + 2, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_8.data2))[3];
        write_byte(hdr_start, BYTES(32) + 3, (ebpf_byte));

        hdr_start += BYTES(64);
    }
    if (hdr->ipv4_options_4.ebpf_valid) {
        if ((u8*)ebpf_packetEnd < hdr_start + BYTES(32)) {
            return XDP_ABORTED;
        }
        
        hdr->ipv4_options_4.data = htonl(hdr->ipv4_options_4.data);
        ebpf_byte = ((char*)(&hdr->ipv4_options_4.data))[0];
        write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_4.data))[1];
        write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_4.data))[2];
        write_byte(hdr_start, BYTES(0) + 2, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv4_options_4.data))[3];
        write_byte(hdr_start, BYTES(0) + 3, (ebpf_byte));

        hdr_start += BYTES(32);
    }
    if (hdr->ipv6.ebpf_valid) {
        if ((u8*)ebpf_packetEnd < hdr_start + BYTES(320)) {
            return XDP_ABORTED;
        }
        
        hdr->ipv6.version_class_label = htonl(hdr->ipv6.version_class_label);
        ebpf_byte = ((char*)(&hdr->ipv6.version_class_label))[0];
        write_byte(hdr_start, BYTES(0) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.version_class_label))[1];
        write_byte(hdr_start, BYTES(0) + 1, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.version_class_label))[2];
        write_byte(hdr_start, BYTES(0) + 2, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.version_class_label))[3];
        write_byte(hdr_start, BYTES(0) + 3, (ebpf_byte));

        hdr->ipv6.len = bpf_htons(hdr->ipv6.len);
        ebpf_byte = ((char*)(&hdr->ipv6.len))[0];
        write_byte(hdr_start, BYTES(32) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.len))[1];
        write_byte(hdr_start, BYTES(32) + 1, (ebpf_byte));

        ebpf_byte = ((char*)(&hdr->ipv6.next_header))[0];
        write_byte(hdr_start, BYTES(48) + 0, (ebpf_byte));

        ebpf_byte = ((char*)(&hdr->ipv6.hop_limit))[0];
        write_byte(hdr_start, BYTES(56) + 0, (ebpf_byte));

        ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[0];
        write_byte(hdr_start, BYTES(64) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[1];
        write_byte(hdr_start, BYTES(64) + 1, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[2];
        write_byte(hdr_start, BYTES(64) + 2, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[3];
        write_byte(hdr_start, BYTES(64) + 3, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[4];
        write_byte(hdr_start, BYTES(64) + 4, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[5];
        write_byte(hdr_start, BYTES(64) + 5, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[6];
        write_byte(hdr_start, BYTES(64) + 6, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[7];
        write_byte(hdr_start, BYTES(64) + 7, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[8];
        write_byte(hdr_start, BYTES(64) + 8, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[9];
        write_byte(hdr_start, BYTES(64) + 9, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[10];
        write_byte(hdr_start, BYTES(64) + 10, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[11];
        write_byte(hdr_start, BYTES(64) + 11, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[12];
        write_byte(hdr_start, BYTES(64) + 12, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[13];
        write_byte(hdr_start, BYTES(64) + 13, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[14];
        write_byte(hdr_start, BYTES(64) + 14, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.src_addr))[15];
        write_byte(hdr_start, BYTES(64) + 15, (ebpf_byte));

        ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[0];
        write_byte(hdr_start, BYTES(192) + 0, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[1];
        write_byte(hdr_start, BYTES(192) + 1, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[2];
        write_byte(hdr_start, BYTES(192) + 2, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[3];
        write_byte(hdr_start, BYTES(192) + 3, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[4];
        write_byte(hdr_start, BYTES(192) + 4, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[5];
        write_byte(hdr_start, BYTES(192) + 5, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[6];
        write_byte(hdr_start, BYTES(192) + 6, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[7];
        write_byte(hdr_start, BYTES(192) + 7, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[8];
        write_byte(hdr_start, BYTES(192) + 8, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[9];
        write_byte(hdr_start, BYTES(192) + 9, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[10];
        write_byte(hdr_start, BYTES(192) + 10, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[11];
        write_byte(hdr_start, BYTES(192) + 11, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[12];
        write_byte(hdr_start, BYTES(192) + 12, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[13];
        write_byte(hdr_start, BYTES(192) + 13, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[14];
        write_byte(hdr_start, BYTES(192) + 14, (ebpf_byte));
        ebpf_byte = ((char*)(&hdr->ipv6.dst_addr))[15];
        write_byte(hdr_start, BYTES(192) + 15, (ebpf_byte));

        hdr_start += BYTES(320);
    }

    if (ostd.multicast_group != 0) {
        do_packet_clones(skb, &multicast_grp_tbl, ostd.multicast_group, NORMAL_MULTICAST, 2);
        return TC_ACT_SHOT;
    }
    if (!ostd.drop && ostd.egress_port == 0) {
        compiler_meta__->pass_to_kernel = true;
        struct ethhdr *ebpf_eth = (struct ethhdr *)(long)skb->data;
        if ((void *)(ebpf_eth + 1) <= (void *)(long)skb->data_end && ebpf_eth->h_proto == skb->protocol && load_dword(ebpf_eth, 0) >> 16 == ebpf_origDstMac) {
            return TC_ACT_OK;
        }
        return bpf_redirect(skb->ifindex, BPF_F_INGRESS);
    }
    skb->priority = ostd.class_of_service;
    return bpf_redirect(ostd.egress_port, 0);
}

char _license[] SEC("license") = "GPL";
