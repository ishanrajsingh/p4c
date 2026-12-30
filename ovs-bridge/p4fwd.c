// Runs the compiled programs on packets from one DPDK port, and sends them to
// another one. This is the least that a switch has to do around the program: it
// has no statistics, no ports besides these two, and the table does not change.
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_prefetch.h>
// Last, because the generated code redefines htons() and others as macros.
#define main bench_main
#include "bench.c"
#undef main

#define BURST 32

static void init_port(uint16_t port, struct rte_mempool *pool) {
    struct rte_eth_conf conf = {0};
    if (rte_eth_dev_configure(port, 1, 1, &conf) ||
        rte_eth_rx_queue_setup(port, 0, 2048, 0, NULL, pool) ||
        rte_eth_tx_queue_setup(port, 0, 2048, 0, NULL) || rte_eth_dev_start(port))
        rte_exit(1, "port %u\n", port);
}

static uint64_t bad;
static uint16_t in_port, out_port;

// Returns millions of packets per second.
static __rte_noinline double forward(program_fn volatile fn, double seconds) {
    uint64_t hz = rte_get_tsc_hz(), packets = 0, start = rte_rdtsc();
    uint64_t end = start + seconds * hz, now;
    do {
        for (int round = 0; round < 256; round++) {
            struct rte_mbuf *in[BURST], *out[BURST];
            uint16_t n = rte_eth_rx_burst(in_port, 0, in, BURST), count = 0;
            for (uint16_t i = 0; i < n; i++) rte_prefetch0(rte_pktmbuf_mtod(in[i], void *));
            for (uint16_t i = 0; i < n; i++) {
                if (fn) {
                    struct packet ctx = {rte_pktmbuf_mtod(in[i], uint8_t *)};
                    struct standard_metadata meta = {0};
                    meta.input_port = 1;
                    meta.packet_length = rte_pktmbuf_pkt_len(in[i]);
                    uint64_t pass = fn(&ctx, &meta);
                    if (!pass || meta.output_action != REDIRECT || meta.output_port != 2) {
                        bad++;
                        rte_pktmbuf_free(in[i]);
                        continue;
                    }
                }
                out[count++] = in[i];
            }
            // The other port has nothing to receive, but a switch has to ask.
            struct rte_mbuf *unexpected[1];
            if (rte_eth_rx_burst(out_port, 0, unexpected, 1))
                rte_exit(1, "a packet from the sink, port %u (source: port %u)\n", out_port, in_port);
            uint16_t sent = rte_eth_tx_burst(out_port, 0, out, count);
            while (sent < count) rte_pktmbuf_free(out[sent++]);
            packets += n;
        }
        now = rte_rdtsc();
    } while (now < end);
    return packets * (double)hz / (now - start) / 1e6;
}

int main(int argc, char **argv) {
    int used = rte_eal_init(argc, argv);
    if (used < 0) rte_exit(1, "EAL\n");
    uint32_t entries = atoi(argv[used + 1]);
    struct rte_mempool *pool = rte_pktmbuf_pool_create("pool", 262143, 256, 0, RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    if (!pool) rte_exit(1, "mempool\n");
    if (rte_eth_dev_get_port_by_name("net_pcap0", &in_port) || rte_eth_dev_get_port_by_name("net_null0", &out_port))
        rte_exit(1, "the ports are missing\n");
    printf("source: port %u, sink: port %u\n", in_port, out_port);
    init_port(in_port, pool);
    init_port(out_port, pool);
    fill_table(entries, false);
    for (uint32_t i = 0; i < entries; i++) map_Pipe_fwd.elems[i].value.u.Pipe_forward.port = 2;

    static const char *names[] = {"no program", "native main", "native whole", "native changed",
                                  "jit main", "jit whole", "jit changed"};
    program_fn fns[] = {NULL, native_main, native_whole, native_changed,
                        load_jit("main"), load_jit("whole"), load_jit("changed")};
    enum { FNS = 7, ROUNDS = 5 };
    double result[FNS][ROUNDS];
    for (int f = 0; f < FNS; f++) forward(fns[f], 0.2);
    for (int r = 0; r < ROUNDS; r++)
        for (int f = 0; f < FNS; f++) result[f][r] = forward(fns[f], 0.4);
    for (int f = 0; f < FNS; f++) {
        qsort(result[f], ROUNDS, sizeof(double), compare);
        printf("RESULT %u|p4 %s|%.2f|%.2f|%.2f\n", entries, names[f], result[f][ROUNDS / 2], result[f][0], result[f][ROUNDS - 1]);
    }
    if (bad) rte_exit(1, "%lu packets had the wrong result\n", (unsigned long)bad);
    return 0;
}
