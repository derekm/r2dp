/*
 * dp_path: end-to-end data-path test through the production fwd/dp_dpdk.c
 * (included directly) on the crypto_openssl vdev under ASan/UBSan:
 *
 *   inner frame -> esp_outbound (forwarder A: OUT policy + EGRESS SA)
 *               -> ESP datagram -> esp_inbound (forwarder B: INGRESS SA +
 *                  IN policy) -> inner packet, byte-identical.
 *
 * Also checks the policy dispositions on the real path: an inner packet
 * outside B's IN selectors is dropped after decrypt (M5), a port-specific
 * DISCARD overrides a covering PROTECT (M5), PROTECT without an SA drops.
 * Runs in CI's DPDK lanes (R2DP_REQUIRE_DPDK=1 turns SKIP into failure).
 */
/* A cryptodev that stops completing: dequeue returns nothing while set. */
static int deq_stuck;
#include "dpdk_int.h"

static uint16_t
test_deq(uint8_t dev, uint16_t qp, struct rte_crypto_op **ops, uint16_t n)
{
	return deq_stuck ? 0 : rte_cryptodev_dequeue_burst(dev, qp, ops, n);
}

/* A queue pair under back-pressure: each call accepts at most the next
 * entry of enq_plan[] (then everything); enq_full refuses every op. */
static int enq_full;
static const uint16_t *enq_plan;
static unsigned enq_plan_n, enq_calls;

static uint16_t
test_enq(uint8_t dev, uint16_t qp, struct rte_crypto_op **ops, uint16_t n)
{
	unsigned c = enq_calls++;

	if (enq_full)
		return 0;
	if (enq_plan && c < enq_plan_n && enq_plan[c] < n)
		n = enq_plan[c];
	return n ? rte_cryptodev_enqueue_burst(dev, qp, ops, n) : 0;
}

static int fails;
#define CHECK(c, m) do { if (c) printf("ok   %s\n", m); \
	else { printf("FAIL %s\n", m); fails++; } } while (0)

static uint8_t key[20] = { 9,8,7,6,5,4,3,2,1,0,1,2,3,4,5,6, 0xde,0xad,0xbe,0xef };
static struct rte_mempool *mp;
static int cdev = -1;

static struct dpdk_priv *
mk_priv(const char *tag)
{
	struct dpdk_priv *d = aligned_alloc(RTE_CACHE_LINE_SIZE, sizeof(*d));
	char n[32];

	if (!d)
		return NULL;
	memset(d, 0, sizeof(*d));
	d->nb_wk = 1;
	dp_wk_init(d, 0);
	d->cdev_id = (uint8_t)cdev;
	d->have_cdev = 1;
	d->cdeq = test_deq;
	d->cenq = test_enq;
	d->spin_max = 1000;
	snprintf(n, sizeof(n), "%s_sess", tag);
	d->sess_mp = rte_cryptodev_sym_session_pool_create(n, 64,
	    rte_cryptodev_sym_get_private_session_size(d->cdev_id), 0, 0,
	    SOCKET_ID_ANY);
	snprintf(n, sizeof(n), "%s_cop", tag);
	d->cop_mp = rte_crypto_op_pool_create(n, RTE_CRYPTO_OP_TYPE_SYMMETRIC,
	    64, 0, sizeof(struct rte_crypto_op) + sizeof(struct rte_crypto_sym_op) +
	    R2DP_GCM_IV_LEN, SOCKET_ID_ANY);
	snprintf(n, sizeof(n), "%s_sad", tag);
	d->sad = dp_sad_create(n, 64);
	if (!d->sess_mp || !d->cop_mp || !d->sad)
		return NULL;
	rte_spinlock_init(&d->lock);
	return d;
}

static void
free_priv(struct dpdk_priv *d)
{
	for (int i = 0; i < (int)sa_cap(d); i++) {
		if ((*sa_at(d, (uint32_t)(i))).used)
			sa_slot_free(d, &(*sa_at(d, (uint32_t)(i))));
	}
	spd_teardown(d);
	dp_sad_destroy(d->sad);
	rte_mempool_free(d->sess_mp);
	rte_mempool_free(d->cop_mp);
	dp_tables_free(d);
	free(d);
}

static void
mk_sa(struct r2dp_sa *r, uint32_t spi)
{
	memset(r, 0, sizeof(*r));
	r->proto = R2DP_PROTO_ESP; r->mode = R2DP_MODE_TUNNEL;
	r->enc = R2DP_ENCR_AES_GCM_16; r->spi = htonl(spi); r->enckeylen = 20;
	r->wsize = 64;
	r->src.family = r->dst.family = R2DP_AF_INET4;
	inet_pton(AF_INET, "192.0.2.1", r->src.addr);
	inet_pton(AF_INET, "192.0.2.2", r->dst.addr);
}

static void
add_sp(struct dpdk_priv *d, uint32_t slid, uint8_t dir, uint8_t act,
    const char *s, uint8_t ps, const char *t, uint8_t pt,
    uint8_t ulp, uint16_t dport)
{
	struct fwd_dp dp = { .priv = d };
	struct r2dp_sp sp;

	memset(&sp, 0, sizeof(sp));
	sp.slid = slid; sp.dir = dir; sp.action = act; sp.ul_proto = ulp;
	sp.sel_src.family = sp.sel_dst.family = R2DP_AF_INET4;
	inet_pton(AF_INET, s, sp.sel_src.addr); sp.pref_src = ps;
	inet_pton(AF_INET, t, sp.sel_dst.addr); sp.pref_dst = pt;
	sp.sel_dst.port = htons(dport);
	sp.tun_src.family = sp.tun_dst.family = R2DP_AF_INET4;
	inet_pton(AF_INET, "192.0.2.1", sp.tun_src.addr);
	inet_pton(AF_INET, "192.0.2.2", sp.tun_dst.addr);
	dpd_sp_add(&dp, &sp);
}

/* Ethernet + IPv4 inner frame (64-byte IP packet). */
static struct rte_mbuf *
inner_frame_len(const char *src, const char *dst, uint8_t proto, uint16_t dport,
    uint8_t *ipcopy, uint16_t len)
{
	struct rte_mbuf *m = rte_pktmbuf_alloc(mp);
	uint8_t *f;

	if (!m)
		return NULL;
	f = (uint8_t *)rte_pktmbuf_append(m, 14 + len);
	if (!f) { rte_pktmbuf_free(m); return NULL; }
	memset(f, 0, 14 + len);
	f[12] = 0x08;
	f[14] = 0x45; f[16] = (uint8_t)(len >> 8); f[17] = (uint8_t)len;
	f[22] = 64; f[23] = proto;
	inet_pton(AF_INET, src, f + 14 + 12);
	inet_pton(AF_INET, dst, f + 14 + 16);
	f[14 + 20 + 2] = (uint8_t)(dport >> 8); f[14 + 20 + 3] = (uint8_t)dport;
	for (int i = 28; i < len; i++) f[14 + i] = (uint8_t)i;
	((struct rte_ipv4_hdr *)(f + 14))->hdr_checksum =
	    rte_ipv4_cksum((struct rte_ipv4_hdr *)(f + 14));
	if (ipcopy)
		memcpy(ipcopy, f + 14, len);
	return m;
}

static struct rte_mbuf *
inner_frame(const char *src, const char *dst, uint8_t proto, uint16_t dport,
    uint8_t *ipcopy)
{
	return inner_frame_len(src, dst, proto, dport, ipcopy, 64);
}

/* Move everything from packet offset `off` on (which must fall inside the
 * last segment) into a new chained segment. */
static struct rte_mbuf *
split_at(struct rte_mbuf *m, uint32_t off)
{
	struct rte_mbuf *last, *t;
	uint32_t base, rest;
	uint8_t *dst;

	if (!m)
		return NULL;
	last = rte_pktmbuf_lastseg(m);
	base = rte_pktmbuf_pkt_len(m) - rte_pktmbuf_data_len(last);
	rest = rte_pktmbuf_data_len(last) - (off - base);
	t = rte_pktmbuf_alloc(mp);
	if (!t || !(dst = (uint8_t *)rte_pktmbuf_append(t, (uint16_t)rest))) {
		rte_pktmbuf_free(t);
		rte_pktmbuf_free(m);
		return NULL;
	}
	memcpy(dst, rte_pktmbuf_mtod_offset(last, uint8_t *, off - base), rest);
	last->data_len = (uint16_t)(last->data_len - rest);
	m->pkt_len -= rest;
	if (rte_pktmbuf_chain(m, t) != 0) {
		rte_pktmbuf_free(t);
		rte_pktmbuf_free(m);
		return NULL;
	}
	return m;
}

/* A -> encrypt -> B -> decrypt.  Returns 1 if an inner packet came out of
 * B (copied to `got`), 0 if dropped; *encrypted says whether A emitted ESP. */
static int tamper_at = -1;   /* >= 0: flip this byte of the ESP datagram */
static int pad_outer;        /* append this many junk bytes to the ESP frame */
static int grow_outer_len;   /* add this to the outer IP total length */

static int
run_len(struct dpdk_priv *a, struct dpdk_priv *b, struct rte_mbuf *m,
    int *encrypted, uint8_t *got, uint16_t len)
{
	struct rte_mbuf *in[1] = { m }, *esp[1] = { NULL }, *dec[BURST_SZ];
	uint16_t nout = 0, nb = 0, ndec = 0;

	esp_outbound(&a->wk[0], in, 1, esp, &nout, &nb);
	*encrypted = nout == 1;
	if (nb && in[0])
		rte_pktmbuf_free(in[0]);          /* bypass: caller would forward */
	if (nout != 1)
		return 0;
	if (!rte_pktmbuf_prepend(esp[0], 14)) { rte_pktmbuf_free(esp[0]); return 0; }
	{
		uint8_t *f = rte_pktmbuf_mtod(esp[0], uint8_t *);
		memset(f, 0, 14); f[12] = 0x08;
		if (tamper_at >= 0 && (uint32_t)tamper_at + 14 < rte_pktmbuf_data_len(esp[0]))
			f[14 + tamper_at] ^= 0x01;
		if (grow_outer_len) {
			uint16_t tl = (uint16_t)((f[16] << 8 | f[17]) + grow_outer_len);
			f[16] = (uint8_t)(tl >> 8); f[17] = (uint8_t)tl;
		}
		if (pad_outer) {
			uint8_t *t = (uint8_t *)rte_pktmbuf_append(esp[0], (uint16_t)pad_outer);
			if (t) memset(t, 0xa5, (size_t)pad_outer);
		}
	}
	esp_inbound(&b->wk[0], esp, 1, dec, &ndec);
	if (ndec != 1)
		return 0;
	memcpy(got, rte_pktmbuf_mtod(dec[0], uint8_t *),
	    RTE_MIN((uint32_t)len, rte_pktmbuf_pkt_len(dec[0])));
	ndec = (uint16_t)rte_pktmbuf_pkt_len(dec[0]);
	rte_pktmbuf_free(dec[0]);
	return ndec == len;
}

static int
run(struct dpdk_priv *a, struct dpdk_priv *b, struct rte_mbuf *m,
    int *encrypted, uint8_t *got)
{
	return run_len(a, b, m, encrypted, got, 64);
}

/* ---- MIGRATE (MOBIKE) ------------------------------------------------- */
static void
set4(struct r2dp_addr *a, const char *ip)
{
	a->family = R2DP_AF_INET4;
	inet_pton(AF_INET, ip, a->addr);
}

/* Move one SA (and optionally one policy) of d from 192.0.2.1->.2 (or
 * whatever `o` says) to src->dst with the given NAT-T encapsulation. */
static int
mig(struct dpdk_priv *d, const struct r2dp_sa *o, const char *src,
    const char *dst, uint8_t natt, uint16_t sport, uint16_t dport,
    const struct r2dp_sp *sp, struct r2dp_sa *out_new)
{
	struct fwd_dp dp = { .priv = d };
	struct r2dp_sa n = *o;
	struct r2dp_sp nsp;
	struct fwd_dp_migrate m = { o, &n, 1, NULL, 0 };
	int r;

	set4(&n.src, src);
	set4(&n.dst, dst);
	n.natt_type = natt;
	n.natt_sport = htons(sport);
	n.natt_dport = htons(dport);
	if (sp) {
		nsp = *sp;
		set4(&nsp.tun_src, src);
		set4(&nsp.tun_dst, dst);
		m.sp_new = &nsp;
		m.nsp = 1;
	}
	r = dpd_migrate(&dp, &m);
	if (out_new)
		*out_new = r == 0 ? n : *o;
	return r;
}

/* Encrypt one frame on a; return the ESP frame (outer IPv4 first) or NULL */
static struct rte_mbuf *
enc1(struct dpdk_priv *a, uint8_t *want)
{
	struct rte_mbuf *in[1], *esp[1] = { NULL };
	uint16_t nout = 0, nb = 0;

	in[0] = inner_frame("10.0.1.5", "10.0.2.5", 1, 0, want);
	if (!in[0])
		return NULL;
	esp_outbound(&a->wk[0], in, 1, esp, &nout, &nb);
	if (nb && in[0])
		rte_pktmbuf_free(in[0]);
	return nout == 1 ? esp[0] : NULL;
}

static int
dec1(struct dpdk_priv *b, struct rte_mbuf *esp, const uint8_t *want)
{
	struct rte_mbuf *v[1] = { esp }, *dec[BURST_SZ];
	uint16_t ndec = 0;
	int ok;

	if (!rte_pktmbuf_prepend(esp, 14)) { rte_pktmbuf_free(esp); return 0; }
	memset(rte_pktmbuf_mtod(esp, uint8_t *), 0, 14);
	rte_pktmbuf_mtod(esp, uint8_t *)[12] = 0x08;
	esp_inbound(&b->wk[0], v, 1, dec, &ndec);
	if (ndec != 1)
		return 0;
	ok = rte_pktmbuf_pkt_len(dec[0]) == 64 &&
	    !memcmp(rte_pktmbuf_mtod(dec[0], uint8_t *), want, 64);
	rte_pktmbuf_free(dec[0]);
	return ok;
}

/* outer header facts of an ESP frame from enc1 */
static void
outer(struct rte_mbuf *m, char *src, char *dst, int *udp, uint16_t *sp,
    uint16_t *dp, uint32_t *seq)
{
	const uint8_t *f = rte_pktmbuf_mtod(m, const uint8_t *);
	unsigned off = (f[0] & 15) * 4;

	inet_ntop(AF_INET, f + 12, src, 16);
	inet_ntop(AF_INET, f + 16, dst, 16);
	*udp = f[9] == IPPROTO_UDP;
	*sp = *dp = 0;
	if (*udp) {
		*sp = (uint16_t)(f[off] << 8 | f[off + 1]);
		*dp = (uint16_t)(f[off + 2] << 8 | f[off + 3]);
		off += 8;
	}
	*seq = (uint32_t)f[off + 4] << 24 | (uint32_t)f[off + 5] << 16 |
	    (uint32_t)f[off + 6] << 8 | f[off + 7];
}

static void
t_migrate(void)
{
	struct dpdk_priv *a = mk_priv("MA"), *b = mk_priv("MB");
	struct fwd_dp dpa = { .priv = a }, dpb = { .priv = b };
	struct r2dp_sa sa, sb, na, nb2;
	struct r2dp_sp spa, spb;
	struct rte_mbuf *m;
	uint8_t want[64];
	char s[16], t[16];
	int udp, okall;
	uint16_t sp, dp;
	uint32_t seq0 = 0, seq;
	struct dp_sa *xa, *xb;

	if (!a || !b) { CHECK(0, "migrate: setup"); return; }
	memset(&spa, 0, sizeof(spa));
	spa.slid = 7; spa.dir = R2DP_DIR_OUT; spa.action = R2DP_ACT_PROTECT;
	spa.mode = R2DP_MODE_TUNNEL; spa.ul_proto = R2DP_PROTO_ANY;
	set4(&spa.sel_src, "10.0.0.0"); spa.pref_src = 16;
	set4(&spa.sel_dst, "10.0.0.0"); spa.pref_dst = 16;
	set4(&spa.tun_src, "192.0.2.1"); set4(&spa.tun_dst, "192.0.2.2");
	spb = spa; spb.dir = R2DP_DIR_IN;
	dpd_sp_add(&dpa, &spa);
	dpd_sp_add(&dpb, &spb);
	mk_sa(&sa, 0x7001); sa.dir = R2DP_DIR_OUT;
	mk_sa(&sb, 0x7001); sb.dir = R2DP_DIR_IN;
	CHECK(sa_install(a, &sa, key, 20, 0, 0) == 0 &&
	    sa_install(b, &sb, key, 20, 0, 1) == 0, "migrate: SA pair installed");
	okall = 1;
	for (int i = 0; i < 3; i++) {
		m = enc1(a, want);
		if (!m) { okall = 0; break; }
		outer(m, s, t, &udp, &sp, &dp, &seq0);
		okall &= dec1(b, m, want);
	}
	CHECK(okall && seq0 == 3 && !strcmp(s, "192.0.2.1") &&
	    !strcmp(t, "192.0.2.2") && !udp, "migrate: traffic before the move");
	xa = sa_at(a, 0); xb = sa_at(b, 0);

	/* rollback: a move that names an SA the dataplane lacks changes nothing */
	{
		struct r2dp_sa two[2] = { sa, sa }, nw[2];
		struct fwd_dp_migrate mm = { two, nw, 2, NULL, 0 };
		nw[0] = sa; set4(&nw[0].src, "198.51.100.1");
		set4(&nw[0].dst, "198.51.100.2");
		two[1].spi = htonl(0x7999); nw[1] = two[1];
		CHECK(dpd_migrate(&dpa, &mm) == -ENOENT && !xa->ep &&
		    xa->dsta == sa_at(a, 0)->dsta, "migrate: unknown SA -> ENOENT, nothing moved");
	}
	/* rollback: the new inbound key belongs to another SA */
	{
		struct r2dp_sa o; mk_sa(&o, 0x7001); o.dir = R2DP_DIR_IN;
		set4(&o.dst, "198.51.100.2");
		CHECK(sa_install(b, &o, key, 20, 0, 1) == 0, "migrate: decoy SA at the new key");
		CHECK(mig(b, &sb, "198.51.100.1", "198.51.100.2", 0, 0, 0, &spb, NULL)
		    == -EEXIST && !xb->ep && b->sad_n == 2,
		    "migrate: key held by another SA -> EEXIST, nothing moved");
		CHECK(sa_install(b, &o, NULL, 0, 1, 1) == 0 && b->sad_n == 1,
		    "migrate: decoy removed");
	}
	/* IPv6 endpoints: the DPDK plane is IPv4-only and says so */
	{
		struct fwd_dp_migrate mm; struct r2dp_sa n6 = sa;
		n6.dst.family = R2DP_AF_INET6;
		mm = (struct fwd_dp_migrate){ &sa, &n6, 1, NULL, 0 };
		CHECK(dpd_migrate(&dpa, &mm) == -EAFNOSUPPORT && !xa->ep,
		    "migrate: IPv6 endpoints -> EAFNOSUPPORT, nothing moved");
	}

	/* 1. address move (RFC 4555 UPDATE_SA_ADDRESSES), no NAT */
	CHECK(mig(a, &sa, "198.51.100.1", "198.51.100.2", 0, 0, 0, &spa, &na) == 0 &&
	    mig(b, &sb, "198.51.100.1", "198.51.100.2", 0, 0, 0, &spb, &nb2) == 0,
	    "migrate: both ends moved");
	m = enc1(a, want);
	CHECK(m != NULL, "migrate: still encrypts after the move (policy rebound)");
	if (m) {
		outer(m, s, t, &udp, &sp, &dp, &seq);
		CHECK(!strcmp(s, "198.51.100.1") && !strcmp(t, "198.51.100.2") && !udp,
		    "migrate: outer header carries the new endpoints");
		CHECK(seq == seq0 + 1, "migrate: ESP sequence continues (SA kept, not reinstalled)");
		CHECK(dec1(b, m, want), "migrate: peer decrypts at its new address");
	}
	CHECK(xb->rp_top == seq0 + 1 && b->sad_n == 1,
	    "migrate: replay window kept; old inbound key gone, one key left");
	{
		union rte_ipsec_sad_key k = { .v4 = { 0x7001, 0, 0 } };
		const union rte_ipsec_sad_key *kp[1] = { &k };
		void *v[1] = { NULL };
		memcpy(&k.v4.dip, nb2.dst.addr, 4);
		CHECK(dp_sad_lookup(b->sad, kp, v, 1) == 1 && v[0] == &xb->sess,
		    "migrate: SAD finds the same session under the new key");
		memcpy(&k.v4.dip, sb.dst.addr, 4);
		v[0] = NULL;
		CHECK(dp_sad_lookup(b->sad, kp, v, 1) == 0 || v[0] == NULL,
		    "migrate: the old key no longer resolves");
	}

	/* 2. NAT appears: float to ESP-in-UDP with NAT-mapped ports */
	CHECK(mig(a, &na, "198.51.100.1", "203.0.113.9", R2DP_NATT_ESPINUDP,
	    4500, 4500, &(struct r2dp_sp){ 0 }, NULL) == -ENOENT,
	    "migrate: unknown policy -> ENOENT, nothing moved");
	spa.tun_src = na.src; spa.tun_dst = na.dst;
	spb.tun_src = nb2.src; spb.tun_dst = nb2.dst;
	{
		/* a sits behind the NAT: it sends 4500->4500, b answers to
		 * a's mapped port (no NAT box in this test, so a's frames
		 * reach b unrewritten) */
		int r1 = mig(a, &na, "198.51.100.1", "203.0.113.9",
		    R2DP_NATT_ESPINUDP, 4500, 4500, &spa, &na);
		int r2 = mig(b, &nb2, "198.51.100.1", "203.0.113.9",
		    R2DP_NATT_ESPINUDP, 61000, 4500, &spb, &nb2);
		if (r1 || r2)
			printf("     nat-t move: a=%d b=%d\n", r1, r2);
		CHECK(!r1 && !r2, "migrate: NAT-T move on both ends");
	}
	m = enc1(a, want);
	if (m) {
		outer(m, s, t, &udp, &sp, &dp, &seq);
		CHECK(udp && sp == 4500 && dp == 4500 && !strcmp(t, "203.0.113.9") &&
		    seq == seq0 + 2, "migrate: ESP-in-UDP with the new ports, sequence continues");
		CHECK(dec1(b, m, want), "migrate: peer decrypts the ESP-in-UDP frame");
	} else
		CHECK(0, "migrate: encrypts after the NAT-T move");
	/* 3. NAT gone again: back to plain ESP */
	spa.tun_src = na.src; spa.tun_dst = na.dst;
	CHECK(mig(a, &na, "198.51.100.1", "203.0.113.9", 0, 0, 0, &spa, &na) == 0,
	    "migrate: NAT-T off in place (same addresses)");
	m = enc1(a, want);
	if (m) {
		outer(m, s, t, &udp, &sp, &dp, &seq);
		CHECK(!udp && seq == seq0 + 3, "migrate: plain ESP again, sequence continues");
		rte_pktmbuf_free(m);
	} else
		CHECK(0, "migrate: encrypts after NAT-T off");
	CHECK(a->n_migrate == 3 && b->n_migrate == 2, "migrate: counted");
	free_priv(a); free_priv(b);
}

int
main(void)
{
	char *ea[] = { "dp_path", "--no-huge", "--no-pci", "-m", "256",
	    "--vdev=crypto_openssl0", "--log-level=1", NULL };
	struct rte_cryptodev_config cc;
	struct rte_cryptodev_qp_conf qc;
	struct dpdk_priv *a, *b;
	struct r2dp_sa r;
	uint8_t want[64], got[64];
	int enc;

	setvbuf(stdout, NULL, _IONBF, 0);
	if (rte_eal_init(7, ea) < 0 ||
	    (cdev = rte_cryptodev_get_dev_id("crypto_openssl0")) < 0) {
		if (getenv("R2DP_REQUIRE_DPDK")) { puts("DPDK setup FAILED"); return 1; }
		puts("SKIP: EAL/crypto_openssl"); return 77;
	}
	memset(&cc, 0, sizeof(cc)); cc.socket_id = SOCKET_ID_ANY; cc.nb_queue_pairs = 1;
	memset(&qc, 0, sizeof(qc)); qc.nb_descriptors = 256;
	if (rte_cryptodev_configure(cdev, &cc) < 0 ||
	    rte_cryptodev_queue_pair_setup(cdev, 0, &qc, SOCKET_ID_ANY) < 0 ||
	    rte_cryptodev_start(cdev) < 0) { puts("cryptodev FAILED"); return 1; }
	mp = rte_pktmbuf_pool_create("dp_path_mb", 256, 0, 0,
	    RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
	a = mk_priv("A"); b = mk_priv("B");
	if (!mp || !a || !b) { puts("setup FAILED"); return 1; }

	/* A: wide OUT PROTECT 10.0.0.0/16 -> 10.0.0.0/16 + EGRESS SA */
	add_sp(a, 1, R2DP_DIR_OUT, R2DP_ACT_PROTECT, "10.0.0.0", 16, "10.0.0.0", 16,
	    R2DP_PROTO_ANY, 0);
	/* B: IN PROTECT only for 10.0.1.0/24 -> 10.0.2.0/24 */
	add_sp(b, 1, R2DP_DIR_IN, R2DP_ACT_PROTECT, "10.0.1.0", 24, "10.0.2.0", 24,
	    R2DP_PROTO_ANY, 0);

	/* PROTECT with no SA yet: dropped, never sent in clear */
	{
		struct rte_mbuf *m = inner_frame("10.0.1.5", "10.0.2.5", 1, 0, want);
		CHECK(!run(a, b, m, &enc, got) && !enc, "PROTECT without SA -> drop");
	}

	/* AH / IPComp SAs are refused, not installed as ESP (upstream
	 * prototype's check) */
	mk_sa(&r, 0x5abc); r.dir = R2DP_DIR_OUT; r.proto = R2DP_PROTO_AH;
	CHECK(sa_install(a, &r, key, 20, 0, 0) == -EOPNOTSUPP && a->sa_n == 0,
	    "AH SA refused (EOPNOTSUPP), nothing installed");
	r.proto = R2DP_PROTO_IPCOMP;
	CHECK(sa_install(a, &r, key, 20, 0, 0) == -EOPNOTSUPP, "IPComp SA refused");
	mk_sa(&r, 0x5001); r.dir = R2DP_DIR_OUT;
	CHECK(sa_install(a, &r, key, 20, 0, 0) == 0, "A: egress SA installed");
	mk_sa(&r, 0x5001); r.dir = R2DP_DIR_IN;
	CHECK(sa_install(b, &r, key, 20, 0, 1) == 0, "B: ingress SA installed");

	{
		struct rte_mbuf *m = inner_frame("10.0.1.5", "10.0.2.5", 1, 0, want);
		int ok = run(a, b, m, &enc, got);
		CHECK(enc, "A encrypts the matching flow");
		CHECK(ok && memcmp(got, want, 64) == 0,
		    "B decrypts it byte-identical (outbound -> inbound round trip)");
	}
	{
		/* matches A's wide OUT policy, but not B's IN selectors */
		struct rte_mbuf *m = inner_frame("10.0.9.5", "10.0.2.5", 1, 0, want);
		int ok = run(a, b, m, &enc, got);
		CHECK(enc && !ok, "inner packet outside B's IN selector dropped after decrypt");
	}

	/* RFC 3948 s2.2 demux on UDP/4500 */
	{
		static uint8_t f[128];
		size_t u = 14 + 20, n;
		#define NT_FRAME(dport, ulen) do { memset(f, 0, sizeof(f)); \
			f[12] = 0x08; f[14] = 0x45; f[14 + 9] = 17; \
			f[u + 2] = (uint8_t)((dport) >> 8); f[u + 3] = (uint8_t)(dport); \
			f[u + 4] = (uint8_t)((ulen) >> 8); f[u + 5] = (uint8_t)(ulen); } while (0)
		NT_FRAME(4500, 9); f[u + 8] = 0xff; n = u + 9;
		CHECK(natt_class(f, (uint32_t)n) == NT_KEEPALIVE, "natt: lone 0xFF is a keepalive");
		NT_FRAME(4500, 8 + 32); n = u + 8 + 32;
		CHECK(natt_class(f, (uint32_t)n) == NT_IKE, "natt: non-ESP marker is IKE");
		f[u + 8 + 3] = 0x01;
		CHECK(natt_class(f, (uint32_t)n) == NT_ESP, "natt: non-zero SPI is ESP-in-UDP");
		CHECK(natt_class(f, (uint32_t)(u + 8 + 6)) == NT_NONE, "natt: runt ESP is not ESP");
		f[u + 4] = 0; f[u + 5] = 8 + 6;
		CHECK(natt_class(f, (uint32_t)n) == NT_NONE,
		    "natt: UDP length too short for an ESP header is not ESP");
		f[u + 5] = 4;
		CHECK(natt_class(f, (uint32_t)n) == NT_NONE, "natt: UDP length below 8 is not ESP");
		f[u + 5] = 8 + 32;
		NT_FRAME(500, 8 + 32); f[u + 8 + 3] = 0x01;
		CHECK(natt_class(f, (uint32_t)n) == NT_NONE, "natt: port 500 is never ESP");
		NT_FRAME(4500, 8 + 32); f[u + 8 + 3] = 0x01; f[14 + 9] = 6;
		CHECK(natt_class(f, (uint32_t)n) == NT_NONE, "natt: not UDP");
		NT_FRAME(4500, 9); f[u + 8] = 0xff;
		CHECK(natt_class(f, (uint32_t)(u + 6)) == NT_NONE, "natt: truncated UDP header");
		#undef NT_FRAME
	}

	/* Stuck device: the batch is dropped and counted, its ops quarantined
	 * (not back in the pool while the device owns them); once the device
	 * completes again they are reclaimed before any new enqueue, and the
	 * path recovers with no op or mbuf leaked. */
	{
		static uint8_t w[64], g[64];
		unsigned cops = rte_mempool_avail_count(a->cop_mp);
		unsigned mbs = rte_mempool_avail_count(mp);
		struct rte_mbuf *m;

		deq_stuck = 1;
		m = inner_frame("10.0.1.5", "10.0.2.5", 1, 0, w);
		CHECK(!run(a, b, m, &enc, g) && !enc, "stuck cryptodev: batch dropped");
		CHECK(a->wk[0].n_dropr[DR_CRYPTO_STUCK] == 1 && a->wk[0].n_crypto_stuck == 1 &&
		    a->wk[0].cq_stale == 1, "stuck cryptodev: counted, one op quarantined");
		CHECK(rte_mempool_avail_count(a->cop_mp) == cops - 1,
		    "stuck cryptodev: quarantined op not returned to the pool");
		m = inner_frame("10.0.1.5", "10.0.2.5", 1, 0, w);
		CHECK(!run(a, b, m, &enc, g) && a->wk[0].n_dropr[DR_CRYPTO_STUCK] == 2 &&
		    a->wk[0].cq_stale == 1, "still stuck: nothing new enqueued behind it");
		deq_stuck = 0;
		m = inner_frame("10.0.1.5", "10.0.2.5", 1, 0, w);
		CHECK(run(a, b, m, &enc, g) && memcmp(g, w, 64) == 0 && a->wk[0].cq_stale == 0,
		    "device back: stale op reclaimed, path recovers");
		CHECK(rte_mempool_avail_count(a->cop_mp) == cops &&
		    rte_mempool_avail_count(mp) == mbs,
		    "no crypto op or mbuf leaked across the stall");
	}

	/* A forged datagram must never decrypt to cleartext: flip a ciphertext
	 * byte (after outer IP 20 + ESP hdr 8 + IV 8) and the ICV's last byte. */
	{
		static uint8_t w[64], g[64];
		struct rte_mbuf *m;
		tamper_at = 20 + 8 + 8 + 4;
		m = inner_frame("10.0.1.5", "10.0.2.5", 1, 0, w);
		CHECK(!run(a, b, m, &enc, g) && enc, "tampered ciphertext -> dropped (auth failure honoured)");
		tamper_at = 20 + 8 + 8 + 64 + 2 + 2 + 15;   /* inside the 16-B ICV */
		m = inner_frame("10.0.1.5", "10.0.2.5", 1, 0, w);
		CHECK(!run(a, b, m, &enc, g) && enc, "tampered ICV -> dropped");
		tamper_at = -1;
	}

	/* Inner IPv6 has no ESP path and must never leave in the clear,
	 * whether or not an IPv6 policy is installed (RFC 4301 default
	 * discard). */
	{
		struct rte_mbuf *in[1], *esp[1] = { NULL };
		uint16_t nout, nb;
		uint64_t v6 = a->wk[0].n_dropr[DR_V6_POLICY];
		uint8_t *f;

		in[0] = rte_pktmbuf_alloc(mp);
		f = in[0] ? (uint8_t *)rte_pktmbuf_append(in[0], 14 + 60) : NULL;
		if (!f) {
			CHECK(0, "v6 frame alloc");
		} else {
			memset(f, 0, 74);
			f[12] = 0x86; f[13] = 0xdd; f[14] = 0x60; f[20] = 59; f[21] = 64;
			nout = nb = 0;
			esp_outbound(&a->wk[0], in, 1, esp, &nout, &nb);
			CHECK(in[0] == NULL && nout == 0 && nb == 0 &&
			    a->wk[0].n_dropr[DR_V6_POLICY] == v6 + 1,
			    "inner IPv6 with no IPv6 policy -> discarded, never clear");
		}
	}

	/* Outer frame longer than its IP datagram (L2 padding, trailing junk):
	 * the ICV is found at the IP total length, so it still decrypts; an
	 * outer total length the frame does not carry is malformed (ported
	 * from the upstream prototype's ip_check). */
	{
		static uint8_t w[64], g[64];
		struct rte_mbuf *m;
		pad_outer = 10;
		m = inner_frame("10.0.1.5", "10.0.2.5", 1, 0, w);
		CHECK(run(a, b, m, &enc, g) && !memcmp(g, w, 64),
		    "ESP frame with 10 trailing bytes decrypts (trimmed to the IP length)");
		pad_outer = 0;
		grow_outer_len = 4;
		m = inner_frame("10.0.1.5", "10.0.2.5", 1, 0, w);
		CHECK(!run(a, b, m, &enc, g) && enc,
		    "outer total length beyond the frame -> dropped");
		grow_outer_len = 0;
	}

	/* Hard byte lifetime: a packet that would reach the limit is not
	 * forwarded (no one-burst overshoot).  The counter snaps to the
	 * limit so the next packet is dead without waiting for ctl. */
	{
		static uint8_t w[64], g[64];
		struct rte_mbuf *m;
		for (int side = 0; side < 2; side++) {
			struct dpdk_priv *p = side ? b : a;
			uint64_t ex = p->wk[0].n_dropr[DR_EXPIRED];
			for (uint32_t k = 0; k < sa_cap(p); k++) {
				struct dp_sa *x = sa_at(p, k);
				if (x && sa_live(x))
					x->hard_bytes = x->bytes + 100000;
			}
			m = inner_frame("10.0.1.5", "10.0.2.5", 1, 0, w);
			CHECK(run(a, b, m, &enc, g) && !memcmp(g, w, 64),
			    side ? "inbound SA with byte room passes"
			         : "egress SA with byte room passes");
			for (uint32_t k = 0; k < sa_cap(p); k++) {
				struct dp_sa *x = sa_at(p, k);
				if (x && sa_live(x))
					x->hard_bytes = x->bytes + 1;
			}
			m = inner_frame("10.0.1.5", "10.0.2.5", 1, 0, w);
			CHECK(!run(a, b, m, &enc, g) &&
			    p->wk[0].n_dropr[DR_EXPIRED] >= ex + 1,
			    side ? "inbound packet that would cross the hard byte limit is not forwarded"
			         : "egress packet that would cross the hard byte limit is not forwarded");
			for (uint32_t k = 0; k < sa_cap(p); k++) {
				struct dp_sa *x = sa_at(p, k);
				if (x && sa_live(x))
					x->hard_bytes = 0;
			}
		}
	}

	/* Inner lengths whose low byte is < 20 (256, 512, 513, 270...) were
	 * dropped by an 8-bit truncation of the mbuf length in the IHL check. */
	{
		static const uint16_t lens[] = { 255, 256, 257, 269, 270, 276, 512, 513, 1024, 1400 };
		static uint8_t w[1500], g[1500];
		int allok = 1;
		for (unsigned k = 0; k < RTE_DIM(lens); k++) {
			struct rte_mbuf *m = inner_frame_len("10.0.1.5", "10.0.2.5", 1, 0, w, lens[k]);
			int ok = m && run_len(a, b, m, &enc, g, lens[k]) && memcmp(g, w, lens[k]) == 0;
			if (!ok) { printf("     len %u failed\n", lens[k]); allok = 0; }
		}
		CHECK(allok, "inner lengths 255..1400 incl. 256/512/513 round-trip");
	}

	/* Outer MTU (ported from the upstream prototype's too-big check):
	 * at 1500, 20 + 8 + 8 + pad4(len + 2) + 16 must fit, so a 1446-byte
	 * inner packet goes and a 1447-byte one is dropped and counted, not
	 * handed to TX oversized.  An IP total length longer than the frame
	 * (or shorter than the header) is malformed, never encrypted. */
	{
		static uint8_t w[1500], g[1500];
		uint64_t tb = a->wk[0].n_dropr[DR_TOO_BIG], mf = a->wk[0].n_dropr[DR_MALFORMED];
		struct rte_mbuf *m;
		a->out_mtu = 1500;
		m = inner_frame_len("10.0.1.5", "10.0.2.5", 1, 0, w, 1446);
		CHECK(m && run_len(a, b, m, &enc, g, 1446) && !memcmp(g, w, 1446),
		    "MTU 1500: 1446-byte inner packet fits after ESP encapsulation");
		m = inner_frame_len("10.0.1.5", "10.0.2.5", 1, 0, w, 1447);
		CHECK(m && !run_len(a, b, m, &enc, g, 1447) && !enc &&
		    a->wk[0].n_dropr[DR_TOO_BIG] == tb + 1,
		    "MTU 1500: 1447-byte inner packet dropped as too_big");
		a->out_mtu = 0;
		m = inner_frame_len("10.0.1.5", "10.0.2.5", 1, 0, w, 100);
		if (m) {
			uint8_t *ip = rte_pktmbuf_mtod(m, uint8_t *) + 14;
			ip[2] = 0; ip[3] = 120;              /* claims 20 more bytes */
		}
		CHECK(m && !run_len(a, b, m, &enc, g, 100) && !enc,
		    "total length beyond the frame -> not encrypted");
		m = inner_frame_len("10.0.1.5", "10.0.2.5", 1, 0, w, 100);
		if (m) {
			uint8_t *ip = rte_pktmbuf_mtod(m, uint8_t *) + 14;
			ip[2] = 0; ip[3] = 12;               /* shorter than the header */
		}
		CHECK(m && !run_len(a, b, m, &enc, g, 100) && !enc &&
		    a->wk[0].n_dropr[DR_MALFORMED] == mf + 2,
		    "total length below the header -> malformed");
	}

	/* Batched crypto: a 32-packet burst (every 8th outside A's policy ->
	 * bypass) is encrypted in one run; packet 5 is then forged and packet
	 * 9 gets an unknown SPI (the SAD key changes mid-burst and back).
	 * Exactly the other protected packets decrypt, in order, byte-identical. */
	{
		enum { N = 32 };
		static uint8_t w[N][64];
		struct rte_mbuf *in[N], *esp[N], *dec[BURST_SZ];
		uint16_t nout = 0, nb = 0, ndec = 0, nprot = 0, good = 1;

		for (int k = 0; k < N; k++) {
			char src[32];
			snprintf(src, sizeof(src), k % 8 == 7 ? "10.1.0.%d" : "10.0.1.%d", k + 1);
			in[k] = inner_frame(src, "10.0.2.5", 17, 1000 + k, w[k]);
			nprot += k % 8 != 7;
		}
		esp_outbound(&a->wk[0], in, N, esp, &nout, &nb);
		CHECK(nout == nprot && nb == N - nprot, "burst: one batched encrypt, bypass left alone");
		for (int k = 0; k < N; k++)
			if (in[k]) rte_pktmbuf_free(in[k]);
		for (uint16_t k = 0; k < nout; k++) {
			uint8_t *f = (uint8_t *)rte_pktmbuf_prepend(esp[k], 14);
			memset(f, 0, 14); f[12] = 0x08;
			if (k == 5) f[14 + 40] ^= 1;
			if (k == 9) f[14 + 20] ^= 0x80;      /* SPI: no such SA */
		}
		esp_inbound(&b->wk[0], esp, nout, dec, &ndec);
		CHECK(ndec == nout - 2, "burst: forged and unknown-SPI packets dropped, the rest decrypt");
		for (uint16_t k = 0, src = 0; k < ndec; k++, src++) {
			/* skip bypass, forged (esp 5 = src 5), unknown SPI (esp 9 = src 10) */
			while (src % 8 == 7 || src == 5 || src == 10) src++;
			if (memcmp(rte_pktmbuf_mtod(dec[k], uint8_t *), w[src], 64)) good = 0;
			rte_pktmbuf_free(dec[k]);
		}
		CHECK(good, "burst: decrypted in order, byte-identical");
	}

	/* Back-pressure (CRYPTOQ CQ1): a queue pair that takes nothing, then
	 * part of the burst, must not lose packets; they go out in sequence
	 * order and decrypt byte-identical, and every op and mbuf returns.
	 * A queue pair that stays full sheds the burst, counted, leak-free. */
	{
		enum { N = 16 };
		static const uint16_t plan[] = { 0, 3, 0, 0, 5, 1 };
		static uint8_t w[N][64];
		struct rte_mbuf *in[N], *esp[N], *dec[BURST_SZ];
		uint16_t nout = 0, nb = 0, ndec = 0, good = 1, inorder = 1;
		uint64_t enqd = a->wk[0].n_dropr[DR_CRYPTO_ENQ];
		unsigned cops = rte_mempool_avail_count(a->cop_mp);
		unsigned mbs = rte_mempool_avail_count(mp);
		uint32_t prev = 0;

		for (int k = 0; k < N; k++) {
			char src[32];
			snprintf(src, sizeof(src), "10.0.1.%d", k + 1);
			in[k] = inner_frame(src, "10.0.2.5", 17, 2000 + k, w[k]);
		}
		enq_plan = plan; enq_plan_n = RTE_DIM(plan); enq_calls = 0;
		esp_outbound(&a->wk[0], in, N, esp, &nout, &nb);
		enq_plan = NULL;
		CHECK(nout == N && a->wk[0].n_dropr[DR_CRYPTO_ENQ] == enqd &&
		    enq_calls > RTE_DIM(plan) - 1,
		    "back-pressure: partial enqueues retried, no packet lost");
		for (int k = 0; k < N; k++)
			if (in[k]) rte_pktmbuf_free(in[k]);
		for (uint16_t k = 0; k < nout; k++) {
			const uint8_t *e = rte_pktmbuf_mtod(esp[k], const uint8_t *);
			uint32_t sq = (uint32_t)e[24] << 24 | (uint32_t)e[25] << 16 |
			    (uint32_t)e[26] << 8 | e[27];   /* ESP seq after IPv4 20 + SPI 4 */
			if (sq <= prev) inorder = 0;
			prev = sq;
			uint8_t *f = (uint8_t *)rte_pktmbuf_prepend(esp[k], 14);
			memset(f, 0, 14); f[12] = 0x08;
		}
		CHECK(inorder, "back-pressure: sequence numbers leave in order");
		esp_inbound(&b->wk[0], esp, nout, dec, &ndec);
		for (uint16_t k = 0; k < ndec; k++) {
			if (k >= N || memcmp(rte_pktmbuf_mtod(dec[k], uint8_t *), w[k], 64))
				good = 0;
			rte_pktmbuf_free(dec[k]);
		}
		CHECK(ndec == N && good, "back-pressure: all decrypt in order, byte-identical");

		for (int k = 0; k < 4; k++) {
			char src[32];
			snprintf(src, sizeof(src), "10.0.1.%d", k + 1);
			in[k] = inner_frame(src, "10.0.2.5", 17, 3000 + k, w[k]);
		}
		enq_full = 1; nout = nb = 0;
		esp_outbound(&a->wk[0], in, 4, esp, &nout, &nb);
		enq_full = 0;
		for (int k = 0; k < 4; k++)
			if (in[k]) rte_pktmbuf_free(in[k]);
		CHECK(nout == 0 && a->wk[0].n_dropr[DR_CRYPTO_ENQ] == enqd + 4 &&
		    a->wk[0].cq_stale == 0,
		    "queue pair stays full: burst shed and counted, nothing quarantined");
		CHECK(rte_mempool_avail_count(a->cop_mp) == cops &&
		    rte_mempool_avail_count(mp) == mbs,
		    "back-pressure: no crypto op or mbuf leaked");
	}

	/* port-specific DISCARD (TCP/23) overrides the covering PROTECT */
	add_sp(a, 2, R2DP_DIR_OUT, R2DP_ACT_DISCARD, "10.0.0.0", 16, "10.0.0.0", 16,
	    6, 23);
	{
		struct rte_mbuf *m = inner_frame("10.0.1.5", "10.0.2.5", 6, 23, want);
		CHECK(!run(a, b, m, &enc, got) && !enc, "TCP/23 DISCARD honoured (port selector)");
		m = inner_frame("10.0.1.5", "10.0.2.5", 6, 22, want);
		CHECK(run(a, b, m, &enc, got) && enc, "TCP/22 still protected end to end");
	}

	/* anti-replay: the same ESP datagram delivered twice is accepted once;
	 * an out-of-order older one inside the window is accepted once too */
	{
		static uint8_t w[64];
		struct rte_mbuf *in[2], *esp[2], *dup[2], *dec[BURST_SZ];
		uint16_t nout = 0, nb = 0, n1 = 0, n2 = 0, n3 = 0, n4 = 0;
		uint64_t rej = b->wk[0].n_dropr[DR_REPLAY];
		in[0] = inner_frame("10.0.1.5", "10.0.2.5", 1, 0, w);
		in[1] = inner_frame("10.0.1.6", "10.0.2.5", 1, 0, w);
		esp_outbound(&a->wk[0], in, 2, esp, &nout, &nb);
		for (int k = 0; k < 2; k++) {
			uint8_t *f = (uint8_t *)rte_pktmbuf_prepend(esp[k], 14);
			memset(f, 0, 14); f[12] = 0x08;
			dup[k] = rte_pktmbuf_copy(esp[k], mp, 0, UINT32_MAX);
		}
		esp_inbound(&b->wk[0], &esp[1], 1, dec, &n1);           /* seq N+1 */
		for (uint16_t k = 0; k < n1; k++) rte_pktmbuf_free(dec[k]);
		esp_inbound(&b->wk[0], &esp[0], 1, dec, &n2);           /* seq N, older */
		for (uint16_t k = 0; k < n2; k++) rte_pktmbuf_free(dec[k]);
		esp_inbound(&b->wk[0], &dup[0], 1, dec, &n3);           /* replay N */
		for (uint16_t k = 0; k < n3; k++) rte_pktmbuf_free(dec[k]);
		esp_inbound(&b->wk[0], &dup[1], 1, dec, &n4);           /* replay N+1 */
		for (uint16_t k = 0; k < n4; k++) rte_pktmbuf_free(dec[k]);
		printf("     replay: n1=%u n2=%u n3=%u n4=%u\n", n1, n2, n3, n4);
		CHECK(nout == 2 && n1 == 1 && n2 == 1, "replay: in-window reordering accepted");
		CHECK(n3 == 0 && n4 == 0 && b->wk[0].n_dropr[DR_REPLAY] == rej + 2,
		    "replay: duplicates dropped (replay)");
	}

	/* per-reason drop counters account for every drop above */
	{
		uint64_t sa = 0, sb = 0;
		char buf[1024] = "";
		FILE *f = tmpfile();
		for (int r = 0; r < DR_NUM; r++) { sa += a->wk[0].n_dropr[r]; sb += b->wk[0].n_dropr[r]; }
		CHECK(sa == a->wk[0].n_drop && sb == b->wk[0].n_drop, "drops: reasons sum to n_drop");
		CHECK(a->wk[0].n_dropr[DR_NO_SA_OUT] == 1, "drops: PROTECT without SA -> no_sa_out");
		CHECK(a->wk[0].n_dropr[DR_POLICY_DISCARD] == 1, "drops: TCP/23 -> policy_discard");
		CHECK(b->wk[0].n_dropr[DR_CRYPTO_FAIL] == 3, "drops: 3 forged datagrams -> crypto_fail");
		CHECK(b->wk[0].n_dropr[DR_INNER_SEL] == 1, "drops: off-selector inner -> inner_sel");
		if (f) {
			size_t n;
			dpd_stats_dump(b, f);
			rewind(f);
			n = fread(buf, 1, sizeof(buf) - 1, f);
			buf[n] = 0;
			fclose(f);
		}
		CHECK(strstr(buf, " crypto_fail=3 ") && strstr(buf, " inner_sel=1 "),
		    "drops: stats dump names each reason");
	}

	/* OUTBOUND O1: buffer segmentation never changes a packet's policy
	 * disposition.  Split inside Ethernet, inside the IPv4 header,
	 * exactly after it and inside the port bytes; two and three
	 * segments.  PROTECT still encrypts byte-identically, a port DISCARD
	 * still drops, and unmatched traffic is still bypass. */
	{
		static const uint32_t cuts[] = { 6, 20, 34, 36, 38 };
		static uint8_t w[64], g[64];
		unsigned mbs = rte_mempool_avail_count(mp);
		uint64_t disc = a->wk[0].n_dropr[DR_POLICY_DISCARD];
		int ok_p = 1, ok_d = 1;

		for (unsigned c = 0; c < RTE_DIM(cuts); c++) {
			struct rte_mbuf *m;

			m = split_at(inner_frame("10.0.1.5", "10.0.2.5", 17, 4789, w),
			    cuts[c]);
			if (!m || m->nb_segs != 2 || !run(a, b, m, &enc, g) || !enc ||
			    memcmp(g, w, 64)) {
				printf("     split at %u: PROTECT not encrypted intact\n", cuts[c]);
				ok_p = 0;
			}
			m = split_at(inner_frame("10.0.1.5", "10.0.2.5", 6, 23, NULL),
			    cuts[c]);
			if (!m || run(a, b, m, &enc, g) || enc) {
				printf("     split at %u: TCP/23 not discarded\n", cuts[c]);
				ok_d = 0;
			}
		}
		CHECK(ok_p, "segmented PROTECT frames encrypt like contiguous ones");
		CHECK(ok_d && a->wk[0].n_dropr[DR_POLICY_DISCARD] == disc + RTE_DIM(cuts),
		    "segmented TCP/23 frames still hit the port DISCARD");
		{
			struct rte_mbuf *m = split_at(split_at(inner_frame("10.0.1.5",
			    "10.0.2.5", 17, 4789, w), 10), 36);

			CHECK(m && m->nb_segs == 3 && run(a, b, m, &enc, g) && enc &&
			    !memcmp(g, w, 64), "three-segment PROTECT frame encrypts intact");
		}
		{
			struct rte_mbuf *in[1], *esp[1] = { NULL };
			uint16_t nout = 0, nb = 0;

			in[0] = split_at(inner_frame("192.168.1.1", "192.168.2.2", 17,
			    4789, NULL), 20);
			esp_outbound(&a->wk[0], in, 1, esp, &nout, &nb);
			CHECK(in[0] && nout == 0 && nb == 1 && in[0]->nb_segs == 2,
			    "segmented unmatched frame stays bypass, untouched");
			rte_pktmbuf_free(in[0]);
		}
		CHECK(rte_mempool_avail_count(mp) == mbs, "segmented frames: no mbuf leaked");
	}

	/* A session a stuck device still holds outlives its SA's deletion
	 * (WORKER W2): the slot stays a zombie, is not handed to a new SA,
	 * and is freed only after the device returns the op -- which the
	 * idle drain collects with no new traffic. */
	{
		static uint8_t w[64], g[64];
		unsigned cops = rte_mempool_avail_count(a->cop_mp);
		unsigned mbs = rte_mempool_avail_count(mp);
		struct rte_mbuf *m;
		struct dp_sa *x;
		struct r2dp_sa r;

		deq_stuck = 1;
		m = inner_frame("10.0.1.5", "10.0.2.5", 1, 0, w);
		(void)run(a, b, m, &enc, g);
		x = a->wk[0].cq_stale_sa;
		CHECK(x && x->pins == 1 && a->wk[0].cq_stale == 1,
		    "stuck op pins its SA's session");
		mk_sa(&r, 0x5001); r.dir = R2DP_DIR_OUT;
		CHECK(sa_install(a, &r, NULL, 0, 1, 0) == 0 && x && x->zombie &&
		    x->cses != NULL && !x->used && a->n_zombie == 1,
		    "SA deleted under a pinned session: slot kept as a zombie, session alive");
		CHECK(sa_install(a, &r, key, 20, 0, 0) == 0 && x && x->zombie &&
		    x->cses != NULL, "a new SA does not take the zombie slot");
		sa_reap(a);
		CHECK(x && x->zombie && a->n_zombie == 1, "reap leaves a still-pinned zombie");
		deq_stuck = 0;
		CHECK(crypto_drain_stale(&a->wk[0]) == 0 && x && x->pins == 0 &&
		    !a->wk[0].cq_stale_sa, "idle drain reclaims the op with no new traffic");
		sa_reap(a);
		CHECK(x && !x->zombie && !x->cses && a->n_zombie == 0,
		    "unpinned zombie reaped, session freed");
		CHECK(rte_mempool_avail_count(a->cop_mp) == cops &&
		    rte_mempool_avail_count(mp) == mbs,
		    "pinned-session recovery: no crypto op or mbuf leaked");
	}

	free_priv(a); free_priv(b);
	t_migrate();
	rte_mempool_free(mp);
	rte_cryptodev_stop(cdev);
	rte_cryptodev_close(cdev);
	rte_eal_cleanup();
	if (fails) { printf("dp_path: %d failures\n", fails); return 1; }
	puts("dp_path: OK");
	return 0;
}
