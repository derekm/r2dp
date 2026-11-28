/*
 * fwd/dpdk_esp.c -- DPDK data plane: ESP packet processing.
 * 
 * Inbound (SAD lookup, NAT-T demux, crypto, our anti-replay window, inner
 * selector check) and outbound (policy match, crypto, NAT-T encapsulation)
 * through librte_ipsec on a lookaside cryptodev, batched per SA.
 */
#ifdef R2DP_HAVE_DPDK

#include "dpdk_int.h"
#include <time.h>
#include <unistd.h>

void
dp_expire_kick(struct dpdk_priv *d)
{
	uint64_t one = 1;
	int fd = d->expire_fd;
	/* fd 0 is "unset" (zeroed test priv). Never write stdin.
	 * write() is warn_unused_result under -Werror; a short write only
	 * means the kick was coalesced or the fd is gone. */
	if (fd > 0 && write(fd, &one, sizeof one) < 0)
		return;
}


/* RFC 3948 s2.2 demux of what arrives on UDP/4500, for an Ethernet frame:
 *  - 0xFF, the only payload byte          -> NAT keepalive (consumed);
 *  - four zero bytes (non-ESP marker)     -> IKE (exception path);
 *  - anything else: a non-zero SPI field  -> ESP-in-UDP, ESP right after
 *    the 8-byte UDP header (no marker).
 * Bounds are checked against `len` (the first segment). */
int
natt_class(const uint8_t *p, uint32_t len)
{
	const uint8_t *u, *pl;
	uint32_t ihl;
	uint16_t ulen;

	if (len < RTE_ETHER_HDR_LEN + sizeof(struct rte_ipv4_hdr) ||
	    p[12] != 0x08 || p[13] != 0x00)
		return NT_NONE;
	p += RTE_ETHER_HDR_LEN; len -= RTE_ETHER_HDR_LEN;
	ihl = (p[0] & 0x0f) * 4u;
	if ((p[0] >> 4) != 4 || ihl < sizeof(struct rte_ipv4_hdr) ||
	    p[9] != IPPROTO_UDP || len < ihl + 8)
		return NT_NONE;
	u = p + ihl;
	if ((((uint16_t)u[2] << 8) | u[3]) != NATT_PORT)
		return NT_NONE;
	ulen = ((uint16_t)u[4] << 8) | u[5];
	pl = u + 8;
	len -= ihl + 8;
	/* The UDP length bounds the payload (as in the upstream prototype):
	 * a datagram too short for the marker / ESP header is not IKE or
	 * ESP-in-UDP, whatever bytes follow it in the frame. */
	if (ulen < 8)
		return NT_NONE;
	if (len > ulen - 8u)
		len = ulen - 8u;
	if (ulen == 9 && len >= 1 && pl[0] == 0xff)
		return NT_KEEPALIVE;
	if (len < 4)
		return NT_NONE;
	if (!pl[0] && !pl[1] && !pl[2] && !pl[3])
		return NT_IKE;
	return len >= sizeof(struct rte_esp_hdr) ? NT_ESP : NT_NONE;
}

/* RFC 4303 s3.4.3 / App. A anti-replay on an authenticated packet's 32-bit
 * sequence number: 1 = accept (and record), 0 = replay / too old.  A zero
 * window means the SA was installed with anti-replay disabled. */
static uint64_t
replay_sqn(const struct dp_sa *ds, uint32_t lo)
{
	uint64_t t = ds->rp_top, sqn = lo;
	uint32_t w = ds->rp_w, tl = (uint32_t)t;

	if (ds->rp_esn) {                /* RFC 4303 App. A2.2 reconstruction */
		uint64_t hi = t >> 32;
		if (tl >= w - 1) {
			if (lo < tl - w + 1) hi++;
		} else if (lo >= tl - w + 1 && hi) {
			hi--;
		}
		sqn = (hi << 32) | lo;
	}
	return sqn;
}

/* Read-only: 1 if our window already refuses lo (zero, too old or seen).
 * Used to give prepare-stage rejections their real reason. */
static int
replay_refused(const struct dp_sa *ds, uint32_t lo)
{
	uint64_t t = ds->rp_top, sqn;

	if (!ds->rp_w)
		return 0;
	sqn = replay_sqn(ds, lo);
	return sqn == 0 || (sqn <= t && (t - sqn >= ds->rp_w ||
	    (ds->rp_map[(sqn % RP_BITS) / 64] & (1ull << (sqn % 64)))));
}

/* Clear window bits for sequence numbers from..to (inclusive, fewer than
 * RP_BITS of them) a word at a time: at most RP_WORDS + 1 steps, not one
 * read-modify-write per bit (REPLAY R2). */
static inline void
rp_clear(uint64_t *map, uint64_t from, uint64_t to)
{
	uint64_t n = to - from + 1;
	uint32_t b = (uint32_t)(from % RP_BITS);

	while (n) {
		uint32_t off = b % 64, take = 64 - off;
		uint64_t mask;

		if (take > n)
			take = (uint32_t)n;
		mask = take == 64 ? ~0ull : ((1ull << take) - 1) << off;
		map[b / 64] &= ~mask;
		n -= take;
		b = (b + take) % RP_BITS;
	}
}

int
replay_accept(struct dp_sa *ds, uint32_t lo)
{
	uint64_t t = ds->rp_top, sqn;
	uint32_t w = ds->rp_w;

	if (!w)
		return 1;

	sqn = replay_sqn(ds, lo);
	if (sqn == 0)
		return 0;
	if (sqn > t) {                   /* advance: clear the slots passed over */
		uint64_t d = sqn - t;
		if (d >= RP_BITS)
			memset(ds->rp_map, 0, sizeof(ds->rp_map));
		else
			rp_clear(ds->rp_map, t + 1, sqn);
		ds->rp_top = sqn;
	} else if (t - sqn >= w) {
		return 0;                    /* left of the window */
	} else if (ds->rp_map[(sqn % RP_BITS) / 64] & (1ull << (sqn % 64))) {
		return 0;                    /* seen */
	}
	ds->rp_map[(sqn % RP_BITS) / 64] |= 1ull << (sqn % 64);
	return 1;
}

/* Run n packets of ONE SA through lookaside crypto as a batch:
 * bulk op alloc -> rte_ipsec prepare -> enqueue -> dequeue (all of it) ->
 * per-op status check -> rte_ipsec process.  Every mbuf in mb[] is consumed:
 * the successfully processed ones are returned in ok[] (count returned),
 * every other one is dropped (counted, freed).  A failed op (AUTH_FAILED on
 * a forged ICV, any error) never reaches rte_ipsec_pkt_process, which does
 * not inspect op status (fail closed). */
/* Test hooks: tests/dp_path.c simulates a device that stops completing. */
#define DP_CRYPTO_SPIN_DEFAULT (1u << 24)

static inline uint16_t
crypto_deq(struct dp_wk *w, struct rte_crypto_op **ops, uint16_t n)
{
	struct dpdk_priv *d = w->d;

	if (unlikely(d->cdeq != NULL))
		return d->cdeq(d->cdev_id, w->cqp, ops, n);
	return rte_cryptodev_dequeue_burst(d->cdev_id, w->cqp, ops, n);
}

static inline uint16_t
crypto_enq(struct dp_wk *w, struct rte_crypto_op **ops, uint16_t n)
{
	struct dpdk_priv *d = w->d;

	if (unlikely(d->cenq != NULL))
		return d->cenq(d->cdev_id, w->cqp, ops, n);
	return rte_cryptodev_enqueue_burst(d->cdev_id, w->cqp, ops, n);
}

/* Reclaim ops a stuck device has since completed: their packets belong to
 * an abandoned batch (already counted as dropped), so free them.  Returns
 * the number still outstanding. */
uint32_t
crypto_drain_stale(struct dp_wk *w)
{
	struct dpdk_priv *d = w->d;
	struct rte_crypto_op *cop[BURST_SZ];

	while (w->cq_stale) {
		uint16_t got = crypto_deq(w, cop,
		    (uint16_t)RTE_MIN(w->cq_stale, (uint32_t)BURST_SZ));
		if (!got)
			break;
		for (uint16_t i = 0; i < got; i++)
			rte_pktmbuf_free(cop[i]->sym->m_src);
		rte_mempool_put_bulk(d->cop_mp, (void **)cop, got);
		w->cq_stale -= got;
	}
	if (!w->cq_stale && w->cq_stale_sa) {
		/* the device holds nothing of this session any more */
		__atomic_sub_fetch(&w->cq_stale_sa->pins, 1, __ATOMIC_RELEASE);
		w->cq_stale_sa = NULL;
	}
	return w->cq_stale;
}

uint16_t
crypto_run(struct dp_wk *w, struct rte_ipsec_session *ss,
    struct rte_mbuf *mb[], uint16_t n, struct rte_mbuf *ok[])
{
	struct dpdk_priv *d = w->d;
	struct rte_crypto_op *cop[BURST_SZ];
	uint16_t k, enq, dq = 0, ng = 0, proc;
	unsigned spins = 0;
	int rp = !(rte_ipsec_sa_type(ss->sa) & RTE_IPSEC_SATP_DIR_MASK);  /* inbound */
	struct dp_sa *ds;

	/* A device still holding an abandoned batch gets nothing new: its next
	 * completions would be indistinguishable from this batch's. */
	if (w->cq_stale && crypto_drain_stale(w)) {
		DROP(w, DR_CRYPTO_STUCK, n);
		for (uint16_t i = 0; i < n; i++)
			rte_pktmbuf_free(mb[i]);
		return 0;
	}
	if (rte_crypto_op_bulk_alloc(d->cop_mp, RTE_CRYPTO_OP_TYPE_SYMMETRIC,
	    cop, n) == 0) {
		for (uint16_t i = 0; i < n; i++) {
			DROP(w, DR_NOMEM, 1);
			rte_pktmbuf_free(mb[i]);
		}
		return 0;
	}
	/* prepare sets each op up (type, status, m_src, and the session:
	 * lksd_none_cop_prepare), so no attach pass of our own; it moves the
	 * mbufs it rejected to the tail */
	k = rte_ipsec_pkt_crypto_prepare(ss, mb, cop, n);
	ds = rp && k < n ? sa_of_sess(d, ss) : NULL;
	for (uint16_t i = k; i < n; i++) {
		/* librte_ipsec's own inbound window may refuse a duplicate
		 * here, before ours sees it; count it as the replay it is
		 * whichever window caught it (COMMITS C11). */
		const struct rte_esp_hdr *eh = ds ? rte_pktmbuf_mtod_offset(mb[i],
		    const struct rte_esp_hdr *, mb[i]->l2_len + mb[i]->l3_len) : NULL;
		DROP(w, eh && replay_refused(ds, rte_be_to_cpu_32(eh->seq)) ?
		    DR_REPLAY : DR_IPSEC_REJECT, 1);
		rte_pktmbuf_free(mb[i]);
	}
	if (k < n)
		rte_mempool_put_bulk(d->cop_mp, (void **)&cop[k], n - k);
	/* A full queue pair is back-pressure, not a verdict (CRYPTOQ CQ1):
	 * re-offer the unaccepted tail, in order, while the device completes
	 * what it took -- within the same bounded spin budget the drain
	 * already uses, so the worker never waits unboundedly.  Outbound ops
	 * already carry their sequence numbers and IVs; offering cop[enq..k)
	 * strictly in order keeps them in order on the wire.  Dequeued ops
	 * land in cop[dq..enq), slots the device already owns, never in the
	 * not-yet-offered tail. */
	enq = 0;
	while (dq < k) {
		uint16_t got = 0, put = 0;

		if (enq < k) {
			put = crypto_enq(w, &cop[enq], k - enq);
			enq += put;
		}
		if (dq < enq) {
			/* own every op before touching any mbuf again */
			got = crypto_deq(w, &cop[dq], enq - dq);
			dq += got;
		}
		if (!put && !got && ++spins > (d->spin_max ? d->spin_max :
		    DP_CRYPTO_SPIN_DEFAULT))
			break;
	}
	/* Never accepted within the budget: the queue pair stayed full.
	 * Those ops are still ours; shed them, counted. */
	for (uint16_t i = enq; i < k; i++) {
		DROP(w, DR_CRYPTO_ENQ, 1);
		rte_pktmbuf_free(cop[i]->sym->m_src);
	}
	if (enq < k)
		rte_mempool_put_bulk(d->cop_mp, (void **)&cop[enq], k - enq);
	if (dq < enq) {
		/* Stuck device: the undequeued ops (and their mbufs) still belong
		 * to it.  Quarantine them -- never back to cop_mp, never touched --
		 * until crypto_drain_stale reclaims them. */
		/* Pin the session too: the PMD may still dereference it
		 * when it finally processes these ops, so the SA must not be
		 * freed until they come back, whatever the grace period
		 * says (WORKER W2).  cq_stale was 0 on entry (the gate
		 * above), so one session at a time. */
		if (!w->cq_stale_sa) {
			w->cq_stale_sa = sa_of_sess(d, ss);
			if (w->cq_stale_sa)
				__atomic_add_fetch(&w->cq_stale_sa->pins, 1,
				    __ATOMIC_RELEASE);
		}
		w->cq_stale += enq - dq;
		w->n_crypto_stuck++;
		DROP(w, DR_CRYPTO_STUCK, enq - dq);
	}
	ds = rp ? sa_of_sess(d, ss) : NULL;
	for (uint16_t i = 0; i < dq; i++) {
		struct rte_mbuf *m = cop[i]->sym->m_src;
		if (cop[i]->status == RTE_CRYPTO_OP_STATUS_SUCCESS) {
			if (ds) {
				/* authenticated: now the sequence number counts */
				const struct rte_esp_hdr *eh = rte_pktmbuf_mtod_offset(
				    m, const struct rte_esp_hdr *, m->l2_len + m->l3_len);
				if (!replay_accept(ds, rte_be_to_cpu_32(eh->seq))) {
					DROP(w, DR_REPLAY, 1);
					rte_pktmbuf_free(m);
					continue;
				}
			}
			ok[ng++] = m;
		} else {
			DROP(w, DR_CRYPTO_FAIL, 1);
			rte_pktmbuf_free(m);
		}
	}
	if (dq)
		rte_mempool_put_bulk(d->cop_mp, (void **)cop, dq);
	if (!ng)
		return 0;
	/* process moves the mbufs it rejected (e.g. replay) to the tail */
	proc = rte_ipsec_pkt_process(ss, ok, ng);
	for (uint16_t i = proc; i < ng; i++) {
		DROP(w, DR_IPSEC_REJECT, 1);
		rte_pktmbuf_free(ok[i]);
	}
	return proc;
}

uint16_t
esp_inbound(struct dp_wk *w, struct rte_mbuf *bufs[], uint16_t nr,
    struct rte_mbuf *out[], uint16_t *nout)
{
	struct dpdk_priv *d = w->d;
	union rte_ipsec_sad_key kkey[BURST_SZ];
	const union rte_ipsec_sad_key *keys[BURST_SZ];
	struct rte_mbuf *pm[BURST_SZ];
	void *sas[BURST_SZ];
	uint8_t pnat[BURST_SZ];          /* arrived as ESP-in-UDP */
	uint32_t nk = 0;
	uint16_t no = 0;

	if (nr > BURST_SZ) nr = BURST_SZ;

	for (uint16_t i = 0; i < nr; i++) {
		struct rte_ether_hdr *eh =
		    rte_pktmbuf_mtod(bufs[i], struct rte_ether_hdr *);
		struct rte_ipv4_hdr *ip;
		struct rte_esp_hdr *es;
		uint8_t ihl;
		uint16_t ipsize;
		uint16_t natlen = 0;   /* NAT-T: the 8-byte UDP header */

		/* Bounds-check against the FIRST segment (data_len), not the
		 * whole packet: a multi-segment or crafted frame must never make
		 * us read past the segment we pointer-walk. */
		if (rte_pktmbuf_data_len(bufs[i]) <
		    RTE_ETHER_HDR_LEN + sizeof(struct rte_ipv4_hdr))
			goto bad;                    /* too short for IP */
		ip = (struct rte_ipv4_hdr *)((uint8_t *)eh + RTE_ETHER_HDR_LEN);
		ihl = (ip->version_ihl & 0x0f) * 4;
		if (ihl < sizeof(struct rte_ipv4_hdr))   /* IHL < 5 */
			goto bad;
		/* NAT-T (RFC 3948): ESP directly after the UDP header on port
		 * 4500.  Strip the 8-byte UDP header before librte_ipsec, which
		 * wants bare IP+ESP; anything else UDP is not ESP. */
		natlen = 0;
		if (ip->next_proto_id == IPPROTO_UDP) {
			if (natt_class(rte_pktmbuf_mtod(bufs[i], const uint8_t *),
			    rte_pktmbuf_data_len(bufs[i])) != NT_ESP)
				goto bad;
			natlen = 8;
		}
		/* ESP header must fit within this segment after the IP header. */
		if (rte_pktmbuf_data_len(bufs[i]) <
		    RTE_ETHER_HDR_LEN + ihl + natlen + sizeof(*es))
			goto bad;
		/* IP total-length must match a sane minimum (don't trust it for
		 * crypto, but reject absurd values early). */
		ipsize = ntohs(ip->total_length);
		if (ipsize < ihl + natlen + sizeof(*es))
			goto bad;
		es = (struct rte_esp_hdr *)((uint8_t *)ip + ihl + natlen);

		/* librte_ipsec's inbound decrypt expects the bare IP+ESP packet
		 * (L2 already consumed), not the Ethernet-framed one the tap
		 * delivers.  Strip the L2 header and set l2_len=0 so the IP sits
		 * at offset 0; otherwise pofs is computed off-by-14 and the
		 * ciphertext/AAD/IV are read from the wrong bytes -> AUTH_FAILED
		 * on every real packet. */
		(void)rte_pktmbuf_adj(bufs[i], RTE_ETHER_HDR_LEN);
		/* The ICV sits at the end of the IP datagram, not of the frame:
		 * drop L2 padding / trailing bytes beyond the outer total
		 * length (else every padded frame fails authentication), and
		 * refuse a total length the frame does not carry. */
		if (ipsize > rte_pktmbuf_pkt_len(bufs[i]))
			goto bad;
		if (ipsize < rte_pktmbuf_pkt_len(bufs[i]))
			rte_pktmbuf_trim(bufs[i],
			    (uint16_t)(rte_pktmbuf_pkt_len(bufs[i]) - ipsize));
		ip = rte_pktmbuf_mtod(bufs[i], struct rte_ipv4_hdr *);
		if (natlen) {
			/* NAT-T: after the eth strip the frame is IP + UDP(8) +
			 * ESP; librte wants bare IP + ESP.  Slide the IP header
			 * (ihl bytes, inside this segment -- checked above) up
			 * over the UDP header and drop the 8 bytes now in front,
			 * instead of moving the whole ESP payload down. */
			uint8_t *base = rte_pktmbuf_mtod(bufs[i], uint8_t *);
			memmove(base + natlen, base, ihl);
			(void)rte_pktmbuf_adj(bufs[i], natlen);
			ip = rte_pktmbuf_mtod(bufs[i], struct rte_ipv4_hdr *);
			ip->next_proto_id = IPPROTO_ESP;
			ip->total_length = rte_cpu_to_be_16((uint16_t)(ipsize - natlen));
		}
		ihl = (ip->version_ihl & 0x0f) * 4;
		es = (struct rte_esp_hdr *)((uint8_t *)ip + ihl);

		bufs[i]->l2_len = 0;
		bufs[i]->l3_len = ihl;
		/* NOTE: do NOT set RTE_MBUF_F_RX_SEC_OFFLOAD here -- that flag
		 * marks a packet already decrypted by inline hardware and is
		 * only for hardware inline offload.  On the OpenSSL CPU-crypto
		 * path (session type NONE) setting it misleads the inbound
		 * prepare about the packet's crypto state. */
		bufs[i]->packet_type = RTE_PTYPE_L3_IPV4;
		if (d->verbose) {
			fprintf(stderr,
			    "r2dp-fwd: rx pkt_len=%u data_len=%u l2_len=%u l3_len=%u "
			    "nextproto=%u dip0=%02x%02x%02x%02x\n",
			    (unsigned)rte_pktmbuf_pkt_len(bufs[i]),
			    (unsigned)rte_pktmbuf_data_len(bufs[i]),
			    (unsigned)bufs[i]->l2_len, (unsigned)bufs[i]->l3_len,
			    (unsigned)ip->next_proto_id,
			    ((uint8_t *)&ip->dst_addr)[0],
			    ((uint8_t *)&ip->dst_addr)[1],
			    ((uint8_t *)&ip->dst_addr)[2],
			    ((uint8_t *)&ip->dst_addr)[3]);
		}
		kkey[nk].v4.spi = ntohl(es->spi);
		/* SAD key is keyed on (SPI, DIP) with DIP held in raw wire-order
		 * bytes -- addr4_to_u32 (SA insert) memcpy's rsa->dst.addr[0..4]
		 * verbatim, so match that exact numeric here, NO byte-swap.
		 * rte_be_to_cpu_32() would swap it and never match an installed
		 * SA (nlook==0 on every real packet). */
		kkey[nk].v4.dip = ip->dst_addr;
		if (d->verbose) {
			fprintf(stderr,
			    "r2dp-fwd: lookup spi=%08x dip=%08x (es.spi=%08x ip.dst=%08x)\n",
			    ntohl(es->spi), rte_be_to_cpu_32(ip->dst_addr),
			    es->spi, ip->dst_addr);
		}
		pm[nk] = bufs[i];
		pnat[nk] = natlen != 0;
		nk++;
		continue;
bad:
		/* malformed/undersized frame: drop it and move on so the rest of
		 * the burst is still processed (a `break` here would leak every
		 * remaining mbuf -- a remote pool-exhaustion DoS). */
		DROP(w, DR_MALFORMED, 1);
		rte_pktmbuf_free(bufs[i]);
	}
	if (nk == 0) {
		if (nout) *nout = 0;
		return 0;
	}

	/* Look up each distinct key once: a burst is normally one flow, and
	 * every SAD lookup is a full hash probe.  Runs of the same (SPI, DIP) share one result. */
	uint32_t nu = 0;
	uint8_t ux[BURST_SZ];
	void *usa[BURST_SZ];

	for (uint32_t i = 0; i < nk; i++) {
		if (!nu || kkey[i].v4.spi != keys[nu - 1]->v4.spi ||
		    kkey[i].v4.dip != keys[nu - 1]->v4.dip)
			keys[nu++] = &kkey[i];
		ux[i] = (uint8_t)(nu - 1);
	}
	uint32_t nlook = dp_sad_lookup(sad_load(d), keys, usa, nu);
	for (uint32_t i = 0; i < nk; i++)
		sas[i] = usa[ux[i]];

	if (d->verbose) {
		fprintf(stderr, "r2dp-fwd: esp_inbound nk=%u nlook=%u\n",
		    (unsigned)nk, (unsigned)nlook);
	}

	if (nlook == 0) {
		/* no SA matched -- drop the whole burst */
		DROP(w, DR_NO_SA_IN, nk);
		for (uint32_t i = 0; i < nk; i++)
			rte_pktmbuf_free(pm[i]);
		if (nout) *nout = 0;
		return nk;
	}

	/* The framing must match the SA (RFC 3948 s3.1): plain ESP for a
	 * NAT-T SA, or ESP-in-UDP for a plain one, is dropped before crypto. */
	for (uint32_t i = 0; i < nk; i++) {
		const struct dp_sa *ds;
		if (!sas[i])
			continue;
		ds = sa_of_sess(d, sas[i]);
		if (!ds) {
			/* not a table slot: fail closed.  A slot being retired
			 * (used == 0) is still valid until the grace period
			 * ends, so a packet that looked it up just before a
			 * rekey swap is still decrypted, not dropped. */
			DROP(w, DR_NO_SA_IN, 1);
			rte_pktmbuf_free(pm[i]);
			pm[i] = NULL;
			sas[i] = NULL;
		} else if ((sa_natt(ds) == R2DP_NATT_ESPINUDP) != pnat[i]) {
			DROP(w, DR_ENCAP, 1);
			rte_pktmbuf_free(pm[i]);
			pm[i] = NULL;
			sas[i] = NULL;
		} else if (ds->owner != w->id) {
			/* another worker owns this SA's replay window */
			DROP(w, DR_STEER, 1);
			rte_pktmbuf_free(pm[i]);
			pm[i] = NULL;
			sas[i] = NULL;
		}
	}

	/* Batch per run of packets on the same SA: one bulk op alloc, prepare,
	 * enqueue and dequeue per run instead of per packet. */
	for (uint32_t i = 0; i < nk; ) {
		struct rte_ipsec_session *ss = sas[i];
		struct rte_mbuf *ok[BURST_SZ];
		uint32_t j = i + 1;
		uint16_t ng;

		if (ss == NULL) {
			if (pm[i]) {               /* no SA: drop */
				DROP(w, DR_NO_SA_IN, 1);
				rte_pktmbuf_free(pm[i]);
			}
			i++;
			continue;
		}
		while (j < nk && sas[j] == ss)
			j++;
		uint64_t rb = 0;        /* this run's bytes, one counter update */
		uint64_t now = (uint64_t)time(NULL);
		struct dp_sa *xs = sa_of_sess(d, ss);
		if (xs && sa_dead(xs, now)) {
			DROP(w, DR_EXPIRED, j - i);
			for (uint32_t k = i; k < j; k++)
				rte_pktmbuf_free(pm[k]);
			i = j;
			continue;
		}

		ng = crypto_run(w, ss, &pm[i], (uint16_t)(j - i), ok);
		for (uint16_t k = 0; k < ng; k++) {
			uint32_t plen = rte_pktmbuf_pkt_len(ok[k]);
			/* Crossing packet is not forwarded. Commit what already
			 * fit, snap the counter to the limit, wake ctl. */
			if (xs && (sa_time_dead(xs, now) ||
			    !sa_byte_room(xs, rb, plen))) {
				if (rb)
					sa_bytes_add(d, ss, rb);
				rb = 0;
				sa_mark_expired(d, xs);
				DROP(w, DR_EXPIRED, 1);
				rte_pktmbuf_free(ok[k]);
				for (uint16_t k2 = k + 1; k2 < ng; k2++) {
					DROP(w, DR_EXPIRED, 1);
					rte_pktmbuf_free(ok[k2]);
				}
				break;
			}
			/* D8: RFC 4301 s5.2 IN selector check + trim to inner IP */
			if (out && no < BURST_SZ && in_inner_ok(d, ss, ok[k])) {
				rb += plen;
				out[no++] = ok[k];
			} else {
				if (d->verbose)
					fprintf(stderr, "r2dp-fwd: inner SEL reject\n");
				DROP(w, DR_INNER_SEL, 1);
				rte_pktmbuf_free(ok[k]);
			}
		}
		if (rb)
			sa_bytes_add(d, ss, rb);
		i = j;
	}
	(void)nlook;
	if (nout) *nout = no;
	return nk;
}

/* Validate + trim a decrypted inner packet and apply inbound_policy_ok. */
int
in_inner_ok(struct dpdk_priv *d, struct rte_ipsec_session *ss,
    struct rte_mbuf *mb)
{
	struct rte_ipv4_hdr *ip;
	struct dp_sa *ds = sa_of_sess(d, ss);
	uint8_t ihl;
	uint16_t iplen, cur;

	if (ds == NULL || rte_pktmbuf_pkt_len(mb) < sizeof(struct rte_ipv4_hdr))
		return 0;
	ip = rte_pktmbuf_mtod(mb, struct rte_ipv4_hdr *);
	if ((ip->version_ihl >> 4) != 4)
		return 0;
	ihl = (ip->version_ihl & 0x0f) * 4;
	if (ihl < (uint8_t)sizeof(struct rte_ipv4_hdr) ||
	    ihl > rte_pktmbuf_data_len(mb))
		return 0;
	/* trim any trailing bytes beyond the inner IP length (padding/NAT-T) */
	iplen = rte_be_to_cpu_16(ip->total_length);
	cur = rte_pktmbuf_pkt_len(mb);
	/* an inner length beyond what was decrypted (or below the header)
	 * is not a packet we can deliver as received */
	if (iplen < ihl || iplen > cur)
		return 0;
	if (iplen < cur)
		rte_pktmbuf_trim(mb, cur - iplen);
	return inbound_policy_ok(d, ds, (const uint8_t *)ip,
	    rte_pktmbuf_data_len(mb));
}


/* Bytes outbound policy classification reads: Ethernet, the largest IPv4
 * header and the four port bytes after it. */
#define DP_CLS_HDR (RTE_ETHER_HDR_LEN + 60 + 4)

/* The frame's leading bytes, contiguous: in place when the first segment
 * holds them (the common case, nothing copied), else read across the
 * chain into `scratch` (DP_CLS_HDR bytes).  Buffer segmentation must not
 * change how the same packet is classified (OUTBOUND O1).  Returns the
 * readable length; 0 when the frame cannot be read. */
static inline uint32_t
frame_head(const struct rte_mbuf *m, uint8_t *scratch, const uint8_t **p)
{
	uint32_t want = RTE_MIN(rte_pktmbuf_pkt_len(m), (uint32_t)DP_CLS_HDR);

	if (rte_pktmbuf_data_len(m) >= want) {
		*p = rte_pktmbuf_mtod(m, const uint8_t *);
		return rte_pktmbuf_data_len(m);
	}
	*p = rte_pktmbuf_read(m, 0, want, scratch);
	return *p ? want : 0;
}

/* Outbound ESP: take inner IPv4 plaintext (L2 already stripped, l2_len=0),
 * look up the OUT policy + EGRESS SA, run rte_ipsec EGRESS encrypt, and write
 * the resulting ESP datagram (outer IP + ESP, L2 NOT yet re-added) into `out`.
 * Non-protected packets are left alone (returned as unchanged bypass). */
void
esp_outbound(struct dp_wk *w, struct rte_mbuf *bufs[], uint16_t nr,
    struct rte_mbuf *out[], uint16_t *nout, uint16_t *nbypass)
{
	struct dpdk_priv *d = w->d;
	uint16_t no = 0, nb = 0, nm = 0;
	struct rte_mbuf *pm[BURST_SZ];
	struct dp_sa *pds[BURST_SZ];
	enum dp_drop why = DR_MALFORMED;

	const struct rte_ipv4_hdr *cip[BURST_SZ] = { NULL };
	const struct r2dp_sp *csp[BURST_SZ];
	struct dp_sa *cds[BURST_SZ];
	size_t cav[BURST_SZ] = { 0 };
	const uint8_t *hp[BURST_SZ];
	uint32_t hl[BURST_SZ];
	uint8_t hs[BURST_SZ][DP_CLS_HDR];

	if (nr > BURST_SZ) nr = BURST_SZ;
	/* Inner IPv6 has no ESP path.  Default is discard (RFC 4301), not
	 * bypass: a config with only IPv4 policies must not leak v6 clear. */
	for (uint16_t i = 0; i < nr; i++) {
		const uint8_t *f;

		hl[i] = 0;
		if (!bufs[i])
			continue;
		hl[i] = frame_head(bufs[i], hs[i], &hp[i]);
		f = hp[i];
		if (hl[i] >= RTE_ETHER_HDR_LEN &&
		    f[12] == 0x86 && f[13] == 0xdd) {
			DROP(w, DR_V6_POLICY, 1);
			rte_pktmbuf_free(bufs[i]);
			bufs[i] = NULL;
		}
	}
	/* inner tap delivers Ethernet: parse the inner IP at the L2 offset for
	 * policy matching (one ACL classify for the whole burst); only STRIP
	 * L2 below for a matched packet so the unconsumed (bypass) mbufs keep
	 * their frame for forwarding. */
	for (uint16_t i = 0; i < nr; i++) {
		const struct rte_ipv4_hdr *ip;

		cip[i] = NULL;
		cav[i] = 0;
		if (!bufs[i] ||
		    hl[i] < RTE_ETHER_HDR_LEN + sizeof(struct rte_ipv4_hdr))
			continue;
		ip = (const struct rte_ipv4_hdr *)(hp[i] + RTE_ETHER_HDR_LEN);
		if ((ip->version_ihl >> 4) != 4)
			continue;
		cip[i] = ip;
		cav[i] = hl[i] - RTE_ETHER_HDR_LEN;
	}
	sp_match_out_burst(d, cip, cav, nr, csp, cds);
	for (uint16_t i = 0; i < nr; i++) {
		struct dp_sa *ds = cds[i];
		const struct r2dp_sp *sp = csp[i];
		uint8_t ihl;
		struct rte_ipv4_hdr *lip;

		if (!bufs[i])
			continue;              /* dropped above (inner IPv6) */
		if (!sp) { nb++; continue; }   /* no matching OUT policy: bypass */

		/* A matched policy decides the disposition (H2, RFC 4301 5.1):
		 * DISCARD always drops; PROTECT with no SA drops (fail-closed, the
		 * SA must exist before we protect); only BYPASS forwards clear. */
		why = DR_POLICY_DISCARD;
		if (sp->action == R2DP_ACT_DISCARD)
			goto drop;
		why = DR_NO_SA_OUT;
		if (sp->action == R2DP_ACT_PROTECT && !ds)
			goto drop;
		if (sp->action != R2DP_ACT_PROTECT) { nb++; continue; } /* BYPASS */
		why = DR_STEER;          /* SA (and its sequence) owned elsewhere */
		if (ds->owner != w->id)
			goto drop;

		/* Once the packet matched a policy, failure below must DROP it, never
		 * leak it back as cleartext: the L2 header is about to be stripped,
		 * so the mbuf is no longer a forwardable frame (H4/H2). */
		why = DR_MALFORMED;
		/* a segmented frame (O1) is made contiguous in its first
		 * segment's own tailroom -- no allocation -- so headers, trim
		 * and the crypto pass see one buffer; one that does not fit
		 * is dropped, never sent clear */
		if (!rte_pktmbuf_is_contiguous(bufs[i]) &&
		    rte_pktmbuf_linearize(bufs[i]) != 0)
			goto drop;
		(void)rte_pktmbuf_adj(bufs[i], RTE_ETHER_HDR_LEN);
		bufs[i]->l2_len = 0;
		lip = rte_pktmbuf_mtod(bufs[i], struct rte_ipv4_hdr *);
		ihl = (lip->version_ihl & 0x0f) * 4;
		why = DR_MALFORMED;
		if (ihl < 20 || ihl > rte_pktmbuf_data_len(bufs[i]))
			goto drop;   /* M5c: reject malformed/oversized IHL */
		bufs[i]->l3_len = ihl;
		bufs[i]->packet_type = RTE_PTYPE_L3_IPV4;
		/* M5a: drop Ethernet padding.  A short inner IP (< 60B with the tap's
		 * eth frame) carries trailing pad after ip->total_length; that pad
		 * would be encrypted into the ESP payload and break the inner ICV at
		 * a real peer that authenticated only the padded length.  Trim to
		 * the IP length so the ESP payload carries exactly the inner packet. */
		{
			uint16_t iplen = rte_be_to_cpu_16(lip->total_length);
			uint32_t cur = rte_pktmbuf_pkt_len(bufs[i]);
			/* a total length shorter than the header or longer than
			 * what arrived would make us encrypt (and the peer
			 * deliver) a packet that is not the one received */
			if (iplen < ihl || iplen > cur)
				goto drop;
			if (iplen < cur)
				rte_pktmbuf_trim(bufs[i], (uint16_t)(cur - iplen));
			/* outer IPv4 [+UDP] + ESP hdr + GCM IV + payload padded
			 * to 4 with pad-length/next-header + ICV.  We do not
			 * fragment: an ESP packet the outer link cannot carry is
			 * dropped and counted here, not silently lost at TX. */
			why = DR_TOO_BIG;
			if (d->out_mtu && 20u +
			    (sa_natt(ds) == R2DP_NATT_ESPINUDP ? 8u : 0u) + 8u + 8u +
			    ((iplen + 2u + 3u) & ~3u) + 16u > d->out_mtu)
				goto drop;
		}

		/* matched + PROTECT + SA: queue for the batched crypto pass */
		pm[nm] = bufs[i];
		pds[nm++] = ds;
		bufs[i] = NULL;
		continue;
drop:
		/* Single drop path: never forward cleartext after a policy matched,
		 * and never leak the mbuf (H4).  Count and mark the slot NULL so
		 * worker_inner does not forward or free it again. */
		DROP(w, why, 1);
		rte_pktmbuf_free(bufs[i]);
		bufs[i] = NULL;
	}

	/* batched crypto, one run per SA (bursts are usually one flow) */
	for (uint16_t i = 0; i < nm; ) {
		struct dp_sa *ds = pds[i];
		struct rte_mbuf *ok[BURST_SZ];
		uint16_t j = i + 1, ng;

		while (j < nm && pds[j] == ds)
			j++;
		uint64_t rb = 0;        /* this run's bytes, one counter update */
		uint64_t now = (uint64_t)time(NULL);
		if (sa_dead(ds, now)) {
			DROP(w, DR_EXPIRED, j - i);
			for (uint16_t k = i; k < j; k++)
				rte_pktmbuf_free(pm[k]);
			i = j;
			continue;
		}

		ng = crypto_run(w, &ds->sess, &pm[i], j - i, ok);
		for (uint16_t k = 0; k < ng; k++) {
			struct rte_mbuf *m = ok[k];
			uint16_t proc = 1;
			uint32_t plen;

			if (!out || no >= BURST_SZ) {
				DROP(w, DR_NOMEM, 1);
				rte_pktmbuf_free(m);
				continue;
			}
			plen = rte_pktmbuf_pkt_len(m);
			if (sa_time_dead(ds, now) || !sa_byte_room(ds, rb, plen)) {
				if (rb)
					__atomic_fetch_add(&ds->bytes, rb, __ATOMIC_RELAXED);
				rb = 0;
				sa_mark_expired(d, ds);
				DROP(w, DR_EXPIRED, 1);
				rte_pktmbuf_free(m);
				for (uint16_t k2 = k + 1; k2 < ng; k2++) {
					DROP(w, DR_EXPIRED, 1);
					rte_pktmbuf_free(ok[k2]);
				}
				break;
			}
			rb += plen;
			{
				struct rte_ipv4_hdr *oip =
				    rte_pktmbuf_mtod(m, struct rte_ipv4_hdr *);
				/* One load per packet: a MIGRATE publishes a whole
				 * new endpoint set, never a half-updated one. */
				const struct dp_ep *ep = sa_ep(ds);
				uint8_t natt = ep ? ep->natt : ds->natt;
				uint16_t nsport = ep ? ep->sport : ds->natt_sport;
				uint16_t ndport = ep ? ep->dport : ds->natt_dport;

				/* moved SA: the rte_ipsec tunnel template still
				 * carries the install-time outer addresses (its
				 * sequence state is what must survive, so it is
				 * not rebuilt); write the current ones */
				if (ep && oip && (oip->version_ihl >> 4) == 4) {
					oip->src_addr = ep->src;
					oip->dst_addr = ep->dst;
				}
				/* NAT-T egress (RFC 3948 s2.1): insert an 8-byte UDP header
				 * after the outer IP, ESP right behind it (no marker: that
				 * is IKE's), ports as iked negotiated, checksum 0. */
				if (natt == R2DP_NATT_ESPINUDP && oip &&
				    (oip->version_ihl >> 4) == 4) {
					uint8_t ihl = (oip->version_ihl & 0x0f) * 4;
					uint32_t len = rte_pktmbuf_pkt_len(m);
					uint8_t *base;
					uint16_t plen;
					/* slide the outer IP header down into the
					 * headroom and put the UDP header in the gap,
					 * rather than moving the ESP payload up */
					if (ihl <= rte_pktmbuf_data_len(m) &&
					    (base = (uint8_t *)rte_pktmbuf_prepend(m, 8))) {
						struct rte_udp_hdr *uh;
						memmove(base, base + 8, ihl);
						oip = (struct rte_ipv4_hdr *)base;
						uh = (struct rte_udp_hdr *)(base + ihl);
						uh->src_port = nsport;
						uh->dst_port = ndport;
						plen = (uint16_t)(len - ihl + 8);
						uh->dgram_len = rte_cpu_to_be_16(plen);
						uh->dgram_cksum = 0;
						oip->next_proto_id = IPPROTO_UDP;
						oip->total_length = rte_cpu_to_be_16(
						    (uint16_t)(len + 8));
						oip->hdr_checksum = 0;
					} else {
						/* no headroom: never send it as bare ESP */
						DROP(w, DR_NOMEM, 1);
						rte_pktmbuf_free(m);
						continue;
					}
				}
				/* librte's outbound tunnel prepare only patches
				 * total_length/packet_id; it leaves hdr_checksum=0, which
				 * every real peer drops (ip_rcv -> InHdrErrors).  Compute
				 * it here (H1). */
				if ((oip->version_ihl >> 4) == 4) {
					oip->hdr_checksum = 0;
					oip->hdr_checksum = rte_ipv4_cksum(oip);
				}
				if (d->verbose) {
					uint8_t *b = rte_pktmbuf_mtod(m, uint8_t *);
					fprintf(stderr,
					    "r2dp-fwd: egress-proc proc=%u pkt=%u b0=%02x%02x%02x%02x%02x%02x%02x%02x\n",
					    proc, (unsigned)rte_pktmbuf_pkt_len(m),
					    b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7]);
				}
			}
			(void)proc;
			w->n_esp++;
			out[no++] = m;
		}
		/* byte-lifetime: count the crypted bytes on this egress SA */
		if (rb)
			__atomic_fetch_add(&ds->bytes, rb, __ATOMIC_RELAXED);
		i = j;
	}
	if (nout) *nout = no;
	if (nbypass) *nbypass = nb;
}


/* ---- multi-worker steering (the dispatcher lcore) -------------------- */

/* SAD key of an outer frame that is ESP or ESP-in-UDP; 0 for anything
 * else (IKE, ARP, clear, malformed). */
static int
steer_key(const struct rte_mbuf *m, union rte_ipsec_sad_key *k)
{
	const uint8_t *p = rte_pktmbuf_mtod(m, const uint8_t *);
	uint32_t len = rte_pktmbuf_data_len(m), off, spi;
	const struct rte_ipv4_hdr *ip;

	if (len < RTE_ETHER_HDR_LEN + sizeof(*ip) || p[12] != 0x08 || p[13] != 0)
		return 0;
	ip = (const struct rte_ipv4_hdr *)(p + RTE_ETHER_HDR_LEN);
	if ((ip->version_ihl >> 4) != 4)
		return 0;
	off = RTE_ETHER_HDR_LEN + (ip->version_ihl & 0x0f) * 4u;
	if (ip->next_proto_id == IPPROTO_UDP) {
		if (natt_class(p, len) != NT_ESP)
			return 0;
		off += 8;
	} else if (ip->next_proto_id != IPPROTO_ESP) {
		return 0;
	}
	if (len < off + 4)
		return 0;
	memcpy(&spi, p + off, 4);
	memset(k, 0, sizeof(*k));
	k->v4.spi = ntohl(spi);
	k->v4.dip = ip->dst_addr;
	return 1;
}

/* Worker owning the inbound SA each outer frame is for: ESP or
 * ESP-in-UDP is looked up in the SAD by (SPI, outer dst), one lookup per
 * distinct consecutive key; everything else (IKE, ARP, clear, SAD misses)
 * goes to worker 0, which forwards or drops it exactly as a single worker
 * would. */
uint16_t
dp_steer_outer(struct dpdk_priv *d, struct rte_mbuf *m[], uint16_t n,
    uint8_t t[], unsigned self)
{
	union rte_ipsec_sad_key k[BURST_SZ];
	const union rte_ipsec_sad_key *kp[BURST_SZ];
	void *sa[BURST_SZ];
	int16_t ux[BURST_SZ];
	uint32_t nu = 0;
	uint16_t away = 0;

	if (n > BURST_SZ)
		n = BURST_SZ;
	for (uint16_t i = 0; i < n; i++) {
		t[i] = 0;
		ux[i] = -1;
		if (!steer_key(m[i], &k[nu]))
			continue;
		if (!nu || k[nu].v4.spi != kp[nu - 1]->v4.spi ||
		    k[nu].v4.dip != kp[nu - 1]->v4.dip) {
			kp[nu] = &k[nu];
			nu++;
		}
		ux[i] = (int16_t)(nu - 1);
	}
	if (!nu || dp_sad_lookup(sad_load(d), kp, sa, nu) == 0)
		return 0;
	for (uint16_t i = 0; i < n; i++) {
		const struct dp_sa *ds;

		if (ux[i] < 0 || !sa[ux[i]])
			continue;
		ds = sa_of_sess(d, sa[ux[i]]);
		t[i] = ds ? (uint8_t)(ds->owner % d->nb_wk) : 0;
		away += ds && t[i] != self;
	}
	return away;
}

/* Worker for each inner (plaintext) frame: the owner of the egress SA its
 * OUT PROTECT policy is bound to (one ACL classify for the burst);
 * anything else (bypass, discard, no SA, non-IPv4) by a hash of the
 * addresses, so a flow stays in order. */
void
dp_steer_inner(struct dpdk_priv *d, struct rte_mbuf *m[], uint16_t n,
    uint8_t t[])
{
	const struct rte_ipv4_hdr *ip[BURST_SZ] = { NULL };
	size_t av[BURST_SZ] = { 0 };
	const struct r2dp_sp *sp[BURST_SZ];
	struct dp_sa *ds[BURST_SZ];
	uint8_t hs[BURST_SZ][DP_CLS_HDR];

	if (n > BURST_SZ)
		n = BURST_SZ;
	for (uint16_t i = 0; i < n; i++) {
		const uint8_t *p;
		uint32_t len = frame_head(m[i], hs[i], &p);
		const struct rte_ipv4_hdr *h;

		if (len < RTE_ETHER_HDR_LEN + sizeof(*h))
			continue;
		h = (const struct rte_ipv4_hdr *)(p + RTE_ETHER_HDR_LEN);
		if ((h->version_ihl >> 4) != 4)
			continue;
		ip[i] = h;
		av[i] = len - RTE_ETHER_HDR_LEN;
	}
	sp_match_out_burst(d, ip, av, n, sp, ds);
	for (uint16_t i = 0; i < n; i++) {
		if (!ip[i])
			t[i] = 0;
		else if (sp[i] && ds[i] && sp[i]->action == R2DP_ACT_PROTECT)
			t[i] = (uint8_t)(ds[i]->owner % d->nb_wk);
		else
			t[i] = (uint8_t)(rte_hash_crc_4byte(ip[i]->dst_addr,
			    rte_hash_crc_4byte(ip[i]->src_addr, 0)) % d->nb_wk);
	}
}

#endif /* R2DP_HAVE_DPDK */
