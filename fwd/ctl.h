/*
 * fwd/ctl.h -- r2dp control-plane server (hardware-agnostic state +
 * entry points).  Implementation in fwd/ctl.c.
 */
#ifndef R2DP_FWD_CTL_H
#define R2DP_FWD_CTL_H

#include <stdint.h>

#include "r2dp/proto.h"
#include "dp.h"

/* The control-plane SAD/SPD grow on demand (doubling, from FWD_SA_INIT
 * entries); FWD_SA_LIMIT only bounds memory against a runaway client. */
#define FWD_SA_INIT  256
#define FWD_SA_LIMIT (1u << 22)

/* Larval (GETSPI-reserved) SAs are held this long before reaping; the kernel
 * treats a reserved-but-never-confirmed SPI as garbage after ~30 s. */
#define R2DP_LARVAL_TTL_S 30

struct fwd_sa_ent {
	int used, larval;
	int inbound;                  /* our GETSPI reservation: ingress SA */
	time_t larva_at;              /* when a larval reservation was made */
	time_t installed_at;          /* when the SA was (re)installed; 0 = never */
	char  soft_notified, hard_notified; /* lifetime EXPIRE thresholds reached */
	char  hard_pending;           /* hard-expired, dataplane delete not done yet */
	struct r2dp_sa sa;
};
struct fwd_sp_ent { int used; struct r2dp_sp sp; };

struct fwd_ctl {
	struct fwd_dp dp;                 /* dataplane backend vtable */
	struct fwd_sa_ent *sad;           /* in-process SAD, nsa slots */
	struct fwd_sp_ent *spd;           /* in-process SPD, nsp slots */
	uint32_t nsa, nsp;
	uint32_t next_slid;
	uint64_t epoch;
	int verbose;
};

/* Initialize the control server against a dataplane vtable. */
int fwd_ctl_init(struct fwd_ctl *c, const char *sockpath, int verbose);

/* Serve the r2dp socket until an error; blocking. */
int fwd_ctl_run(struct fwd_ctl *c, const char *sockpath);

#endif /* R2DP_FWD_CTL_H */
