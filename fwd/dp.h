/*
 * fwd/dp.h -- dataplane abstraction for the r2dp forwarder.
 *
 * ctl.c (the r2dp control server) is hardware-agnostic: it applies SAD/SPD
 * to the dataplane through this small vtable.  The DPDK dataplane
 * (fwd/dp_dpdk.c) implements it with rte_ipsec_sad / rte_acl and the
 * run-to-completion packet loop; a P4/XDP2 backend would implement the same
 * interface behind the identical r2dp socket.
 *
 * MT: the control thread and the packet threads share the dataplane.  The
 * implementation must serialize (usually an rte_spinlock or RCU) so a
 * mid-flight SA_ADD never races a lookup.
 */
#ifndef R2DP_FWD_DP_H
#define R2DP_FWD_DP_H

#include <signal.h>
#include <stddef.h>
#include <stdint.h>

#include "r2dp/proto.h"

struct fwd_dp;

/* sa_add `add` flag: the SA protects traffic TO us (its SPI was allocated by
 * our GETSPI), so install it for ingress/decrypt in the inbound SAD.  Without
 * it an add is an outbound (egress/encrypt) SA for the SPD-driven egress leg. */
#define FWD_DP_SA_INBOUND 0x2

/* One R2DP_MIGRATE as the control plane resolved it: sa_old[i] is the SA as
 * installed (lookup key spi + dst + proto), sa_new[i] the same SA with only
 * its endpoints and NAT-T encapsulation changed; sp_new[i] a policy (by
 * slid) with only its tunnel endpoints changed. */
struct fwd_dp_migrate {
	const struct r2dp_sa *sa_old, *sa_new;
	uint32_t nsa;
	const struct r2dp_sp *sp_new;
	uint32_t nsp;
};

struct fwd_dp_ops {
	/* Fill the dataplane's supported-crypto bitmaps (enc_caps/integ_caps)
	 * in the fwd_dp, not a const member of this ops table. */
	void (*caps)(struct fwd_dp *dp);

	/* Install (add!=0) or remove (add==0) an SA in the dataplane.
	 * `blob` is the AEAD key material (cipher key || salt, enckeylen
	 * bytes) when present.  The dataplane keeps its own copy.  `add` may
	 * carry FWD_DP_SA_INBOUND (see above). */
	int (*sa_add)(struct fwd_dp *dp, int add,
	    const struct r2dp_sa *sa, const void *blob, size_t blen);

	/* Install or remove a policy.  ->sp_add returns the assigned slid
	 * (for SP_ADD with slid=0) via sp->slid. */
	int (*sp_add)(struct fwd_dp *dp, struct r2dp_sp *sp);
	int (*sp_del)(struct fwd_dp *dp, const struct r2dp_sp *sp);

	/* Optional: current byte count crypted on the SA keyed by (spi, dip),
	 * for byte-lifetime EXPIRE.  Returns -1 if the SA is unknown. */
	int64_t (*sa_bytes)(struct fwd_dp *dp, uint32_t spi, uint32_t dip);

	/* Optional: set the hard byte lifetime (0 = none) the dataplane
	 * enforces itself on the SA keyed by (spi, dip), after a
	 * lifetime-only UPDATE.  Returns -ENOENT if the SA is unknown. */
	int (*sa_set_hard_bytes)(struct fwd_dp *dp, uint32_t spi, uint32_t dip,
	    uint64_t hard);

	/* Optional: absolute unix-second deadline for the hard time
	 * lifetime (0 = none).  Same keying as sa_set_hard_bytes. */
	int (*sa_set_hard_time)(struct fwd_dp *dp, uint32_t spi, uint32_t dip,
	    uint64_t deadline);

	/* Optional: move SAs and tunnel policies to new endpoints in place
	 * (R2DP_MIGRATE, see struct fwd_dp_migrate).  All or nothing: on a
	 * negative return the dataplane is exactly as before.  Absent: the
	 * forwarder refuses MIGRATE with EOPNOTSUPP and does not advertise
	 * R2DP_FEAT_MIGRATE. */
	int (*migrate)(struct fwd_dp *dp, const struct fwd_dp_migrate *mg);

	/* Optional: start/stop the datapath packet threads. */
	int (*start)(struct fwd_dp *dp);
	void (*stop)(struct fwd_dp *dp);

	/* Optional: called from the control loop on every pass (at least
	 * every 500 ms) for deferred control-side work, e.g. compacting
	 * the policy classifier.  Never on a packet thread. */
	void (*idle)(struct fwd_dp *dp);
};

struct fwd_dp {
	const struct fwd_dp_ops *ops;
	void *priv;             /* backend private state */
	int wake_fd;            /* optional eventfd ctl polls; -1 = none */
	uint32_t flags;

	/* Capability bitmaps the dataplane actually supports. */
	uint32_t caps_bits_enc[8];
	uint32_t caps_bits_integ[8];
};

/* Set (async-signal-safely) by the SIGUSR1 handler; the datapath worker
 * dumps its counters, incl. per-reason drops, and clears it. */
extern volatile sig_atomic_t fwd_stats_req;

/* Packet-worker bound for -n (DPDK backend); main validates against it
 * before probing.  Override at build time with -Ddp_max_wk=N. */
#ifndef DP_MAX_WK
#define DP_MAX_WK 8
#endif

/* Defaults: zero -> no backend (ctl.c still answers protocol). */
void fwd_dp_init(struct fwd_dp *dp);

/* DPDK backend (fwd/dp_dpdk.c).  argc/argv after DPDK EAL init.  nh_size:
 * initial next-hop table size in peers (0 = default; it grows, dpdk_nh.h). */
int fwd_dp_dpdk_probe(struct fwd_dp *dp, int *argc, char **argv[],
    const char *sockpath, int verbose, int nb_workers, unsigned nh_size);

/* P4/SWX backend (fwd/dp_p4.c).  spec_path: compiled SWX spec (p4/r2dp.out);
 * NULL uses the compiled-in default.  Built only with -Denable_p4=enabled. */
int fwd_dp_p4_probe(struct fwd_dp *dp, int *argc, char **argv[],
    const char *spec_path);

/* Linux kernel XFRM backend (fwd/dp_xfrm.c, `r2dp-fwd --dp kernel`):
 * opens NETLINK_XFRM and probes which transforms the kernel accepts.
 * cleanup != 0: remove every SA/SP this process installed on stop. */
int fwd_dp_xfrm_probe(struct fwd_dp *dp, int verbose, int cleanup);
void fwd_dp_xfrm_free(struct fwd_dp *dp);

#endif /* R2DP_FWD_DP_H */
