/*
 * r2dp control protocol (v1): the contract between a PF_KEY-like client
 * (the racoon2 shim) and a forwarder (DPDK app or the mock).
 *
 * Transport: AF_UNIX SOCK_SEQPACKET, one message per datagram, host
 * endian (local only).  Requests are answered by a completion carrying
 * the same type and seq.  EXPIRE/ACQUIRE are unsolicited forwarder->client.
 *
 * Nothing here depends on racoon2.  Algorithms are IANA IKEv2 transform
 * IDs, protocols are IP protocol numbers; the client translates.
 *
 * Layout rule: every struct is fixed-size with explicit padding and a
 * _Static_assert, so both sides can memcpy it.
 */
#ifndef R2DP_PROTO_H
#define R2DP_PROTO_H

#include <stdint.h>
#include <stdlib.h>

#define R2DP_MAGIC        0x50443252u        /* "R2DP" little-endian */
#define R2DP_VERSION      2                  /* v2: r2dp_sa.dir (was pad0) */
#define R2DP_MAX_MSG      4096
#define R2DP_MAX_KEY      64                 /* per key blob, bytes */
#define R2DP_MAX_REPLAY_WIN 1024             /* r2dp_sa.replay_win cap */
#define R2DP_DEFAULT_SOCK "/run/r2dp/r2dp.sock"
#define R2DP_ENV_SOCK     "R2DP_SOCK"

/* The one rule for the control socket path, shared by the forwarder and
 * every client: an explicit non-empty path, else a non-empty $R2DP_SOCK,
 * else R2DP_DEFAULT_SOCK.  Empty means unset everywhere (CONFIG CF3). */
static inline const char *
r2dp_sock_path(const char *path)
{
	const char *e;

	if (path && *path)
		return path;
	e = getenv(R2DP_ENV_SOCK);
	return e && *e ? e : R2DP_DEFAULT_SOCK;
}

enum r2dp_msg_type {
	R2DP_HELLO = 1,    /* c->f  struct r2dp_hello       */
	R2DP_HELLO_ACK,    /* f->c  struct r2dp_hello_ack   */
	R2DP_GETSPI,       /* c->f  struct r2dp_sa (+spi_min/max); reply fills spi */
	R2DP_SA_ADD,       /* struct r2dp_sa + enckey + authkey */
	R2DP_SA_UPDATE,    /* same; must follow GETSPI or exist */
	R2DP_SA_DEL,       /* key = spi + dst + proto           */
	R2DP_SA_GET,       /* key = spi + dst + proto           */
	R2DP_SA_DUMP,      /* reply: one SA_DUMP per entry, MORE until last */
	R2DP_SP_ADD,       /* struct r2dp_sp (R2DP_SPF_UPDATE = upsert) */
	R2DP_SP_DEL,       /* by slid if nonzero, else dir+selector */
	R2DP_SP_GET,       /* by slid                            */
	R2DP_SP_DUMP,      /* reply: one SP_DUMP per policy, MORE until last */
	R2DP_EXPIRE,       /* f->c  struct r2dp_sa, .expired = 1 soft / 2 hard */
	R2DP_ACQUIRE,      /* f->c  struct r2dp_sa (provisional until M4) */
	R2DP_MIGRATE,      /* c->f  struct r2dp_migrate; reply echoes it, .moved
	                    * filled (only if HELLO_ACK has R2DP_FEAT_MIGRATE) */
	R2DP_MSG_MAX
};

/* header flags */
#define R2DP_HF_MORE    0x1u   /* more messages follow for this seq (dump) */
#define R2DP_HF_NOKEYS  0x2u   /* SA message carries no key tail (default on completions) */

struct r2dp_hdr {
	uint32_t magic;
	uint16_t version;
	uint16_t type;     /* enum r2dp_msg_type */
	uint32_t len;      /* total bytes incl. header */
	uint32_t seq;      /* echoed in completions */
	uint32_t status;   /* errno-style, 0 = ok (completions only) */
	uint32_t flags;    /* R2DP_HF_* */
};
_Static_assert(sizeof(struct r2dp_hdr) == 24, "r2dp_hdr layout");

/* ---- addresses ------------------------------------------------------ */
#define R2DP_AF_UNSET 0
#define R2DP_AF_INET4 4
#define R2DP_AF_INET6 6

struct r2dp_addr {
	uint8_t  family;   /* R2DP_AF_*; UNSET => field not present */
	uint8_t  pad;
	uint16_t port;     /* network order, 0 = any */
	uint32_t scope;    /* IPv6 scope id */
	uint8_t  addr[16]; /* v4 uses addr[0..3] */
};
_Static_assert(sizeof(struct r2dp_addr) == 24, "r2dp_addr layout");

/* ---- shared constants (wire values, not racoon's) ------------------ */
#define R2DP_PROTO_ESP    50
#define R2DP_PROTO_AH     51
#define R2DP_PROTO_IPCOMP 108
#define R2DP_PROTO_ANY    255   /* selector ul_proto wildcard */

#define R2DP_MODE_TRANSPORT 1
#define R2DP_MODE_TUNNEL    2

#define R2DP_DIR_IN   1
#define R2DP_DIR_OUT  2
#define R2DP_DIR_FWD  3

#define R2DP_ACT_PROTECT 1
#define R2DP_ACT_DISCARD 2
#define R2DP_ACT_BYPASS  3

#define R2DP_LVL_REQUIRE 1
#define R2DP_LVL_USE     2
#define R2DP_LVL_UNIQUE  3

/* SP .protos bitmask (a policy may bundle several) */
#define R2DP_SPP_ESP     0x1
#define R2DP_SPP_AH      0x2
#define R2DP_SPP_IPCOMP  0x4

#define R2DP_NATT_NONE      0
#define R2DP_NATT_ESPINUDP  1

#define R2DP_SAF_ESN     0x1u   /* RFC 4303 extended sequence numbers */
#define R2DP_SPF_UPDATE  0x1u   /* SP_ADD: replace if selector exists */

/*
 * IANA IKEv2 ESP transform IDs used in .enc / .integ.
 * AEAD transforms (GCM/CCM/ChaCha20-Poly1305): .integ = 0 and the
 * enckey tail is cipher_key || 4-byte salt (RFC 4106/4309/7634).
 */
#define R2DP_ENCR_3DES        3
#define R2DP_ENCR_NULL        11
#define R2DP_ENCR_AES_CBC     12
#define R2DP_ENCR_AES_CTR     13
#define R2DP_ENCR_AES_CCM_8   14
#define R2DP_ENCR_AES_CCM_12  15
#define R2DP_ENCR_AES_CCM_16  16
#define R2DP_ENCR_AES_GCM_8   18
#define R2DP_ENCR_AES_GCM_12  19
#define R2DP_ENCR_AES_GCM_16  20
#define R2DP_ENCR_CHACHA20_POLY1305 28

#define R2DP_INTEG_NONE            0
#define R2DP_INTEG_HMAC_MD5_96     1
#define R2DP_INTEG_HMAC_SHA1_96    2
#define R2DP_INTEG_AES_XCBC_96     5
#define R2DP_INTEG_AES_CMAC_96     8
#define R2DP_INTEG_HMAC_SHA2_256_128 12
#define R2DP_INTEG_HMAC_SHA2_384_192 13
#define R2DP_INTEG_HMAC_SHA2_512_256 14

/* ---- HELLO ----------------------------------------------------------- */
#define R2DP_ROLE_UNSPEC 0
#define R2DP_ROLE_IKED   1
#define R2DP_ROLE_SPMD   2
#define R2DP_ROLE_CTL    3

struct r2dp_hello {
	uint32_t role;
	uint32_t pid;
	uint32_t reserved[2];
};
_Static_assert(sizeof(struct r2dp_hello) == 16, "r2dp_hello layout");

#define R2DP_FEAT_ESN     0x01u
#define R2DP_FEAT_NATT    0x02u
#define R2DP_FEAT_IPV6    0x04u
#define R2DP_FEAT_EXPIRE  0x08u
#define R2DP_FEAT_ACQUIRE 0x10u
#define R2DP_FEAT_INLINE  0x20u
#define R2DP_FEAT_MIGRATE 0x40u   /* R2DP_MIGRATE: move SAs to new endpoints */

struct r2dp_hello_ack {
	uint64_t epoch;          /* changes on forwarder restart: resync trigger */
	uint32_t max_msg;
	uint32_t features;       /* R2DP_FEAT_* */
	uint32_t enc_caps[8];    /* bit n = IANA encr transform n supported */
	uint32_t integ_caps[8];  /* bit n = IANA integ transform n supported */
};
_Static_assert(sizeof(struct r2dp_hello_ack) == 80, "r2dp_hello_ack layout");

/* ---- SA -------------------------------------------------------------- */
/*
 * Message = hdr + struct r2dp_sa + enckey[enckeylen] + authkey[authkeylen]
 * (tail absent when R2DP_HF_NOKEYS).  Lookup key for DEL/GET/UPDATE:
 * spi + dst + proto.
 */
struct r2dp_sa {
	uint64_t lft_hard_time, lft_hard_bytes;   /* 0 = infinite */
	uint64_t lft_soft_time, lft_soft_bytes;
	uint64_t cur_alloc, cur_add, cur_use, cur_bytes;   /* forwarder -> client */
	uint32_t spi;                 /* NETWORK byte order (as rcpfk_msg) */
	uint32_t reqid;
	uint32_t saflags;             /* R2DP_SAF_* */
	uint32_t spi_min, spi_max;    /* host order; GETSPI only, 0 = default */
	uint8_t  proto;               /* R2DP_PROTO_* */
	uint8_t  mode;                /* R2DP_MODE_* */
	uint8_t  enc;                 /* R2DP_ENCR_* */
	uint8_t  integ;               /* R2DP_INTEG_* */
	uint8_t  wsize;               /* replay window (packets); 0 = anti-replay
	                               * disabled (PF_KEY sadb_sa_replay) */
	uint8_t  natt_type;           /* R2DP_NATT_* */
	uint8_t  expired;             /* EXPIRE only: 1 soft, 2 hard */
	uint8_t  dir;                 /* v2: R2DP_DIR_IN (protects traffic to
	                               * us: decrypt) / R2DP_DIR_OUT (encrypt);
	                               * 0 = unspecified: the forwarder infers
	                               * IN for an SA completing its GETSPI */
	uint16_t natt_sport, natt_dport;   /* network order; meaningful only if natt_type != NONE
	                                    * (iked sets them to 500 even for non-NAT-T SAs) */
	uint16_t enckeylen, authkeylen;    /* bytes of tail */
	uint32_t replay_win;          /* replay window (packets) when it does not
	                               * fit wsize; 0 = use wsize.  Senders set
	                               * wsize = 255 alongside it so a forwarder
	                               * that predates the field still protects.
	                               * Capped at R2DP_MAX_REPLAY_WIN. */
	struct r2dp_addr src, dst;         /* tunnel endpoints */
	struct r2dp_addr natoa_src, natoa_dst;  /* UNSET if none */
};
_Static_assert(sizeof(struct r2dp_sa) == 200, "r2dp_sa layout");

/* Effective anti-replay window of an SA, in packets (0 = off). */
static inline uint32_t
r2dp_sa_window(const struct r2dp_sa *sa)
{
	return sa->replay_win ? sa->replay_win : sa->wsize;
}

/* ---- SP -------------------------------------------------------------- */
struct r2dp_sp {
	uint64_t lft_hard_time, lft_hard_bytes;
	uint32_t slid;                /* policy id; 0 on add => forwarder assigns */
	uint32_t reqid;
	uint32_t flags;               /* R2DP_SPF_* */
	uint32_t pad0;
	uint8_t  dir;                 /* R2DP_DIR_* */
	uint8_t  ul_proto;            /* IP proto or R2DP_PROTO_ANY */
	uint8_t  pref_src, pref_dst;  /* selector prefix lengths */
	uint8_t  action;              /* R2DP_ACT_* */
	uint8_t  mode;                /* R2DP_MODE_* */
	uint8_t  level;               /* R2DP_LVL_* */
	uint8_t  protos;              /* R2DP_SPP_* */
	char     tag[16];
	struct r2dp_addr sel_src, sel_dst;   /* selector (ports in addr.port) */
	struct r2dp_addr tun_src, tun_dst;   /* tunnel endpoints (tunnel mode) */
};
_Static_assert(sizeof(struct r2dp_sp) == 152, "r2dp_sp layout");

/* ---- MIGRATE (RFC 4555 MOBIKE / NAT mapping change) ----------------- */
/*
 * Move every live SA of `proto`/`mode` whose tunnel endpoints are
 * (old_src, old_dst) -- and whose reqid fits, when both are nonzero -- to
 * (new_src, new_dst), with the NAT-T encapsulation given here, and retarget
 * the PROTECT tunnel policies (of `dir`, 0 = any) with those tunnel
 * endpoints the same way.  Mirrors XFRM_MSG_MIGRATE: the SA keeps its SPI,
 * keys, sequence numbers and replay window; nothing is reinstalled.  All
 * or nothing: on error no SA or SP has moved.  Addresses compare without
 * ports; .port is ignored.  Matching nothing is not an error (.moved = 0:
 * an earlier MIGRATE for the other direction already moved them).
 */
struct r2dp_migrate {
	uint32_t reqid;               /* 0 = any */
	uint8_t  dir;                 /* R2DP_DIR_*, 0 = any (policies only) */
	uint8_t  proto;               /* R2DP_PROTO_* */
	uint8_t  mode;                /* R2DP_MODE_* */
	uint8_t  natt_type;           /* R2DP_NATT_* after the move */
	uint16_t natt_sport, natt_dport;   /* network order, NAT-T only */
	uint32_t flags;               /* none defined: must be 0 */
	uint32_t moved;               /* reply: SAs moved */
	uint32_t moved_sp;            /* reply: policies retargeted */
	struct r2dp_addr old_src, old_dst;
	struct r2dp_addr new_src, new_dst;
};
_Static_assert(sizeof(struct r2dp_migrate) == 120, "r2dp_migrate layout");

#endif /* R2DP_PROTO_H */
