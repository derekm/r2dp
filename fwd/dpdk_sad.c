/*
 * fwd/dpdk_sad.c -- DPDK data plane: SA table.
 * 
 * r2dp SA -> rte_ipsec_sa + crypto session, the inbound SAD (SPI, DIP),
 * slot install/retire under d->lock with QSBR grace periods, byte-lifetime
 * counters, and the capability bits the transforms above actually support.
 */
#ifdef R2DP_HAVE_DPDK

#include "dpdk_int.h"
#include <time.h>

/* ------------------------------------------------------------------ */
void
dpdk_caps(struct fwd_dp *dp)
{
	uint32_t *enc_caps = dp->caps_bits_enc;
	uint32_t *integ_caps = dp->caps_bits_integ;

	memset(enc_caps, 0, sizeof(enc_caps[0]) * R2DP_CAP_WORDS);
	memset(integ_caps, 0, sizeof(integ_caps[0]) * R2DP_CAP_WORDS);
	/* Advertise only the AES-GCM-16 tunnel transform dp_sa_init actually
	 * implements.  AES-CBC was listed but is refused (dp_sa_init only
	 * accepts AES_GCM_16); advertising it would make racoon2 negotiate
	 * something the dataplane cannot install. */
	enc_caps[0] = (1u << R2DP_ENCR_AES_GCM_16);
	/* AEAD transforms carry their auth inside; the INTEG side is NONE. */
	integ_caps[0] = (1u << R2DP_INTEG_NONE);
}

static int
addr4_to_u32(const struct r2dp_addr *a, uint32_t *out)
{
	if (a->family != R2DP_AF_INET4)
		return -EAFNOSUPPORT;
	memcpy(out, a->addr, 4);
	return 0;
}

/* ---- growth (ctl thread, d->lock held) --------------------------- */

static uint32_t pool_gen;     /* process-wide: DPDK object names are global */

static int
grow_fail_injected(struct dpdk_priv *d)
{
	if (!d->inject_grow_fail)
		return 0;
	d->inject_grow_fail--;
	return 1;
}

static void *
chunk_alloc(struct dpdk_priv *d, size_t esz)
{
	size_t sz = (size_t)DP_CHUNK * esz;
	void *p;

	if (grow_fail_injected(d))
		return NULL;
	p = aligned_alloc(RTE_CACHE_LINE_SIZE,
	    RTE_ALIGN_CEIL(sz, RTE_CACHE_LINE_SIZE));
	if (p)
		memset(p, 0, sz);
	return p;
}

/* Add one chunk of SA slots and publish it: the chunk pointer first, then
 * the new cap with a release store.  Existing slots never move. */
int
dp_sa_grow(struct dpdk_priv *d)
{
	uint32_t c = d->sa_cap / DP_CHUNK;
	struct dp_sa *ch;

	if (c >= DP_MAX_CHUNKS || !(ch = chunk_alloc(d, sizeof(*ch)))) {
		d->n_grow_fail++;
		return -ENOMEM;
	}
	for (uint32_t i = 0; i < DP_CHUNK; i++)
		ch[i].idx = c * DP_CHUNK + i;
	__atomic_store_n(&d->sa_chunk[c], ch, __ATOMIC_RELEASE);
	__atomic_store_n(&d->sa_cap, (c + 1) * DP_CHUNK, __ATOMIC_RELEASE);
	d->n_grow++;
	return 0;
}

int
dp_sp_grow(struct dpdk_priv *d)
{
	uint32_t c = d->sp_cap / DP_CHUNK;
	struct dp_sp_ent *ch;

	if (c >= DP_MAX_CHUNKS || !(ch = chunk_alloc(d, sizeof(*ch)))) {
		d->n_grow_fail++;
		return -ENOMEM;
	}
	__atomic_store_n(&d->sp_chunk[c], ch, __ATOMIC_RELEASE);
	__atomic_store_n(&d->sp_cap, (c + 1) * DP_CHUNK, __ATOMIC_RELEASE);
	d->n_grow++;
	return 0;
}

/* Grow ahead of need (at 75% use) so that a failed allocation costs
 * nothing while free slots remain; grow on demand when none are left.
 * Returns a free SA slot, or -ENOMEM only when the table is full and
 * cannot grow (existing SAs are untouched either way). */
static int
sa_free_slot(struct dpdk_priv *d)
{
	if ((uint64_t)(d->sa_n + 1) * 4 > (uint64_t)d->sa_cap * 3)
		(void)dp_sa_grow(d);
	for (uint32_t i = 0; i < d->sa_cap; i++)
		if (!sa_at(d, i)->used && !sa_at(d, i)->zombie)
			return (int)i;
	if (dp_sa_grow(d) < 0)
		return -ENOMEM;
	return (int)(d->sa_cap - DP_CHUNK);
}

/* Free all chunks (teardown; no worker running). */
void
dp_tables_free(struct dpdk_priv *d)
{
	for (uint32_t c = 0; c < DP_MAX_CHUNKS; c++) {
		free(d->sa_chunk[c]);
		free(d->sp_chunk[c]);
		d->sa_chunk[c] = NULL;
		d->sp_chunk[c] = NULL;
	}
	d->sa_cap = d->sp_cap = d->sa_n = d->sp_n = 0;
	/* overflow session pools (every session must be freed by now) */
	for (uint32_t i = 0; i < d->n_sess_more; i++)
		rte_mempool_free(d->sess_more[i]);
	d->n_sess_more = 0;
}

static struct rte_cryptodev_sym_session *
sess_create(struct dpdk_priv *d, struct rte_crypto_sym_xform *x)
{
	struct rte_cryptodev_sym_session *s;
	struct rte_mempool *mp;
	char name[RTE_MEMPOOL_NAMESIZE];

	s = rte_cryptodev_sym_session_create(d->cdev_id, x, d->sess_mp);
	for (uint32_t i = 0; !s && i < d->n_sess_more; i++)
		s = rte_cryptodev_sym_session_create(d->cdev_id, x,
		    d->sess_more[i]);
	if (s || !d->sess_mp)
		return s;
	if (d->n_sess_more >= DP_MAX_SESS_POOLS || grow_fail_injected(d)) {
		d->n_grow_fail++;
		return NULL;
	}
	snprintf(name, sizeof(name), "r2dp_sess%u",
	    __atomic_add_fetch(&pool_gen, 1, __ATOMIC_RELAXED));
	mp = rte_cryptodev_sym_session_pool_create(name, DP_SESS_POOL,
	    rte_cryptodev_sym_get_private_session_size(d->cdev_id), 0, 0,
	    SOCKET_ID_ANY);
	if (!mp) {
		d->n_grow_fail++;
		return NULL;
	}
	d->sess_more[d->n_sess_more++] = mp;
	d->n_grow++;
	return rte_cryptodev_sym_session_create(d->cdev_id, x, mp);
}

/* SAD keys are the 4-byte-aligned (spi, dip) head of rte_ipsec_sadv4_key;
 * rte_hash_crc in DPDK 23.11 reads them with a direct 8-byte load, which
 * is misaligned (UBSan) -- copy the key out first. */
static uint32_t
dp_sad_hash(const void *key, uint32_t len, uint32_t init)
{
	uint64_t v;

	(void)len;      /* always DP_SAD_KEY_LEN */
	memcpy(&v, key, sizeof(v));
	return rte_hash_crc_8byte(v, init);
}

struct rte_hash *
dp_sad_create(const char *name, uint32_t cap)
{
	struct rte_hash_parameters hp;

	memset(&hp, 0, sizeof(hp));
	hp.name = name;
	hp.entries = cap < 8 ? 8 : cap;
	hp.key_len = DP_SAD_KEY_LEN;
	hp.hash_func = dp_sad_hash;
	hp.socket_id = SOCKET_ID_ANY;
	hp.extra_flag = RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY_LF |
	    RTE_HASH_EXTRA_FLAGS_EXT_TABLE;
	return rte_hash_create(&hp);
}

/* Inbound SAD growth: build a SAD of (at least) twice the capacity holding
 * every live inbound SA, publish it, and destroy the old one after a grace
 * period (workers keep looking up in the old one until then).  A table
 * that cannot take every key is retried larger before giving up; on
 * failure the old SAD keeps serving.  d->sad_cap == 0: fixed size (tests). */
#define DP_SAD_GROW_TRIES 3
static int
sad_grow(struct dpdk_priv *d)
{
	struct rte_hash *ns = NULL, *old = d->sad;
	char name[RTE_HASH_NAMESIZE];
	uint32_t ncap = d->sad_cap ? d->sad_cap * 2 : DP_SAD_INIT;

	if (grow_fail_injected(d)) {
		d->n_grow_fail++;
		return -ENOMEM;
	}
	for (int t = 0; t < DP_SAD_GROW_TRIES && !ns; t++, ncap *= 2) {
		snprintf(name, sizeof(name), "r2dp_sad%u",
		    __atomic_add_fetch(&pool_gen, 1, __ATOMIC_RELAXED));
		ns = dp_sad_create(name, ncap);
		if (!ns)
			break;
		for (uint32_t i = 0; i < d->sa_cap; i++) {
			struct dp_sa *ds = sa_at(d, i);
			struct rte_ipsec_sadv4_key k = { ds->spi, ds->dip, 0 };

			if (!ds->used || !ds->inbound)
				continue;
			if (rte_hash_add_key_data(ns, &k, &ds->sess) < 0) {
				dp_sad_destroy(ns);
				ns = NULL;
				break;
			}
		}
		if (ns)
			break;
	}
	if (!ns) {
		d->n_grow_fail++;
		return -ENOMEM;
	}
	__atomic_store_n(&d->sad, ns, __ATOMIC_RELEASE);
	d->sad_cap = ncap;
	d->n_grow++;
	if (d->rcu)
		r2dp_qsbr_sync(d->rcu);
	dp_sad_destroy(old);
	return 0;
}

/* r2dp SA -> rte_ipsec_sa + crypto session + ipsec session.  M1: AES-GCM-16
 * tunnel.  AEAD key blob = cipher key (16) || salt (4) = 20 bytes (M0 f3).
 * `inbound` distinguishes an SA protecting traffic TO us (our GETSPI: install
 * in the inbound SAD, INGRESS+DECRYPT) from the peer's (EGRESS+ENCRYPT for
 * the egress leg, not yet in the SAD). */
static int
dp_sa_init(struct dpdk_priv *d, struct dp_sa *ds, const struct r2dp_sa *rsa,
    const void *key, size_t keylen, int inbound)
{
	struct rte_ipsec_sa_prm prm;
	struct rte_crypto_sym_xform aead;
	struct rte_ipv4_hdr eh;   /* prm.tun.hdr points here: outlives init below */
	size_t sa_sz;
	int ret;

	/* The blob handed over must be exactly what the SA header claims:
	 * enckeylen (cipher key || salt) followed by authkeylen. */
	if (key == NULL || keylen != (size_t)rsa->enckeylen + rsa->authkeylen)
		return -EINVAL;
	if (!d->have_cdev)
		return -ENODEV;
	/* D10: refuse what the data plane cannot honour, instead of accepting
	 * and silently misbehaving.  M1 is IPv4 AES-GCM tunnel; NAT-T (ESP-in-UDP
	 * 4500) is now handled by the outer-tap demux (uf1), so a NAT-T SA is
	 * acceptable -- its ESP decrypts the same way after the encap is stripped. */
	/* only ESP: an AH (or IPComp) SA would otherwise be installed as
	 * ESP-GCM -- different protection than asked for (the upstream
	 * prototype refuses it the same way) */
	if (rsa->proto != R2DP_PROTO_ESP)
		return -EOPNOTSUPP;
	if (rsa->natt_type != R2DP_NATT_NONE &&
	    rsa->natt_type != R2DP_NATT_ESPINUDP)
		return -EOPNOTSUPP;              /* unknown NAT-T encapsulation */
	if (rsa->src.family != R2DP_AF_INET4 ||
	    rsa->dst.family != R2DP_AF_INET4)
		return -EAFNOSUPPORT;           /* IPv4 only */
	if (rsa->mode != R2DP_MODE_TUNNEL)
		return -EOPNOTSUPP;             /* tunnel mode only */
	ret = r2dp_gcm_sa_prm(rsa, key, inbound, &prm, &aead, &eh);
	if (ret < 0)
		return ret;

	/* Size the SA from the *filled* prm (rte_ipsec_sa_size(NULL) returns
	 * -EINVAL, i.e. -22).  Mirrors ipsec-secgw/sa.c ipsec_sa_init. */
	sa_sz = rte_ipsec_sa_size(&prm);
	if ((int)sa_sz < 0)
		return -EINVAL;
	ds->sa = rte_zmalloc(NULL, sa_sz, RTE_CACHE_LINE_SIZE);
	if (!ds->sa)
		return -ENOMEM;

	if (rte_ipsec_sa_init(ds->sa, &prm, sa_sz) < 0) {
		rte_free(ds->sa);
		ds->sa = NULL;
		return -EINVAL;
	}

	/* crypto session: from the first pool with room, adding a pool when
	 * they are all full (sessions go back to their own pool on free) */
	ds->cses = sess_create(d, &aead);
	if (!ds->cses) {
		rte_ipsec_sa_fini(ds->sa);
		rte_free(ds->sa);
		ds->sa = NULL;
		return -ENOMEM;
	}

	/* bind it into an rte_ipsec_session.  We drive the ASYNC cryptodev path
	 * (rte_ipsec_pkt_crypto_prepare + enqueue/dequeue on the OpenSSL device),
	 * which librte_ipsec keys off RTE_SECURITY_ACTION_TYPE_NONE.  CPU_CRYPTO
	 * would select the SYNC prepare (rte_ipsec_pkt_cpu_prepare) instead, so
	 * the async call would hit the wrong function -- a crash on the first
	 * decrypted packet. */
	memset(&ds->sess, 0, sizeof(ds->sess));
	ds->sess.sa = ds->sa;
	ds->sess.type = RTE_SECURITY_ACTION_TYPE_NONE;
	ds->sess.crypto.ses = ds->cses;
	ds->sess.crypto.dev_id = d->cdev_id;
	if (rte_ipsec_session_prepare(&ds->sess) < 0) {
		rte_cryptodev_sym_session_free(d->cdev_id, ds->cses);
		rte_ipsec_sa_fini(ds->sa);
		rte_free(ds->sa);
		ds->sa = NULL; ds->cses = NULL;
		return -EINVAL;
	}

	ds->spi = ntohl(rsa->spi);
	ds->proto = rsa->proto;
	ds->rp_top = 0;
	memset(ds->rp_map, 0, sizeof(ds->rp_map));
	ds->rp_w = r2dp_sa_window(rsa); /* 0 = off; ctl caps it at RP_BITS */
	ds->rp_esn = (rsa->saflags & R2DP_SAF_ESN) != 0;
	/* tunnel endpoints: addr4_to_u32 memcpy's rsa->dst.addr[0..4], raw wire
	 * order; match that exactly for endpoint selection (H3). */
	memcpy(&ds->dsta, &rsa->dst.addr[0], 4);
	memcpy(&ds->srca, &rsa->src.addr[0], 4);
	ds->used = 1;
	return 0;
}

/* Tear down one slot: free the crypto session, ipsec SA, and zero it.
 * Caller holds d->lock. */
void
sa_slot_free(struct dpdk_priv *d, struct dp_sa *ds)
{
	if (ds->cses)
		rte_cryptodev_sym_session_free(d->cdev_id, ds->cses);
	if (ds->sa)
		rte_ipsec_sa_fini(ds->sa);
	rte_free(ds->sa);
	free(ds->ep);    /* past the retire grace period: no reader left */
	{
		/* zero around `used` (already 0 via the release store in
		 * sa_slot_retire): a stale binding may still load it */
		uint32_t idx = ds->idx;
		memset(ds, 0, offsetof(struct dp_sa, used));
		memset((uint8_t *)ds + offsetof(struct dp_sa, used) + 1, 0,
		    sizeof(*ds) - offsetof(struct dp_sa, used) - 1);
		__atomic_store_n(&ds->used, 0, __ATOMIC_RELEASE);
		ds->idx = idx;
	}
}

/* H5: retire a slot the worker may currently be using.  Step 1 (unlink):
 * clear `used` under the lock so SA/SP lookups stop returning this session,
 * and drop it from the inbound SAD.  Step 2: wait for the worker to pass a
 * grace period (it reports quiescent after each loop, i.e. after its crypto
 * path has finished touching every session it grabbed this iteration).  Only
 * then free the session memory -- this is what prevents the ctl<->worker
 * use-after-free on SA_DEL / rekey under traffic.  Caller holds d->lock. */
static void
sa_slot_retire(struct dpdk_priv *d, struct dp_sa *ds, int sad_del)
{
	struct rte_ipsec_sadv4_key keyv = { ds->spi, ds->dip, 0 };
	int inbound = ds->inbound && sad_del;
	int32_t pos = -1;

	__atomic_store_n(&ds->used, 0, __ATOMIC_RELEASE); /* unlink from worker */
	if (inbound) {
		pos = rte_hash_del_key(d->sad, &keyv);
		if (pos >= 0 && d->sad_n)
			d->sad_n--;
	}
	if (d->rcu)
		r2dp_qsbr_sync(d->rcu);
	/* lock-free table: the key slot is reused only after the readers
	 * that might still hold it have passed the grace period above */
	if (pos >= 0)
		(void)rte_hash_free_key_with_position(d->sad, pos);
	/* Past the grace period no worker can newly pin this session; one
	 * that already did (a stuck device holds its ops) keeps it alive.
	 * Don't wait for the device: leave a zombie for sa_reap. */
	if (__atomic_load_n(&ds->pins, __ATOMIC_ACQUIRE)) {
		ds->zombie = 1;
		d->n_zombie++;
		return;
	}
	sa_slot_free(d, ds);
}

void
sa_reap(struct dpdk_priv *d)
{
	for (uint32_t i = 0; d->n_zombie && i < d->sa_cap; i++) {
		struct dp_sa *ds = sa_at(d, i);

		if (ds->zombie && !__atomic_load_n(&ds->pins, __ATOMIC_ACQUIRE)) {
			sa_slot_free(d, ds);    /* clears zombie */
			d->n_zombie--;
		}
	}
}

/* Least-loaded worker for a new tunnel.  An existing tunnel (either
 * direction, or a rekey of the same endpoints) keeps its worker, so
 * replay and the outbound sequence never move.  Caller holds d->lock.
 * Counts live SAs, not a hash: equal counts take the lowest id, which
 * is round-robin on a fresh table and rebalances after deletes. */
static uint8_t
tun_owner(struct dpdk_priv *d, uint32_t sip, uint32_t dip)
{
	uint32_t lo = sip < dip ? sip : dip;
	uint32_t hi = sip < dip ? dip : sip;
	unsigned n[DP_MAX_WK] = { 0 };
	unsigned best = 0;
	uint32_t cap = sa_cap(d);

	if (d->nb_wk <= 1)
		return 0;
	for (uint32_t i = 0; i < cap; i++) {
		struct dp_sa *x = sa_at(d, i);
		uint32_t a, b;

		if (!x->used || x->owner >= d->nb_wk)
			continue;
		a = x->srca < x->dsta ? x->srca : x->dsta;
		b = x->srca < x->dsta ? x->dsta : x->srca;
		if (a == lo && b == hi)
			return x->owner;
		n[x->owner]++;
	}
	for (unsigned w = 1; w < d->nb_wk; w++)
		if (n[w] < n[best])
			best = w;
	return (uint8_t)best;
}

/* ------------------------------------------------------------------ */
int
sa_install(struct dpdk_priv *d, const struct r2dp_sa *rsa,
    const void *key, size_t keylen, int remove, int inbound)
{
	struct rte_ipsec_sadv4_key keyv;
	uint32_t dip = 0, sip = 0;
	int idx = -1, ret;

	if (addr4_to_u32(&rsa->dst, &dip) < 0)
		return -EAFNOSUPPORT;
	(void)addr4_to_u32(&rsa->src, &sip);

	rte_spinlock_lock(&d->lock);

	if (remove) {
		for (uint32_t i = 0; i < d->sa_cap; i++) {
			struct dp_sa *x = sa_at(d, i);
			if (x->used && x->spi == ntohl(rsa->spi) &&
			    x->proto == rsa->proto && x->dip == dip) {
				sa_slot_retire(d, x, 1);
				d->sa_n--;
				(void)spd_rebuild(d);  /* rebind to a remaining SA */
				break;
			}
		}
		rte_spinlock_unlock(&d->lock);
		return 0;
	}

	/* Upsert (SA_ADD on a larval, or SA_UPDATE on a live SA): the SAD key is
	 * (SPI, DIP), so installing a new session for the same SPI requires a
	 * del-then-add.  Find the slot holding that SPI+DIP's current session.
	 * The match and the del must use the SAME (SPI, DIP) key; SPIs are only
	 * unique per destination, so matching on SPI+proto alone could tear down
	 * another peer's SA. */
	idx = -1;
	for (uint32_t i = 0; i < d->sa_cap; i++) {
		struct dp_sa *x = sa_at(d, i);
		if (x->used && x->proto == rsa->proto &&
		    x->spi == ntohl(rsa->spi) && x->dip == dip) {
			idx = (int)i;
			break;
		}
	}

	/* The (SPI, DIP, proto) match ignores direction, and the SAD key and
	 * its count follow the inbound SA only: an update that flips the
	 * direction would leave a stale SAD key (or a missing one) and skew
	 * sad_n.  Refuse it, old SA untouched; the caller deletes and adds
	 * (SADB S3). */
	if (idx >= 0 && !sa_at(d, (uint32_t)idx)->inbound != !inbound) {
		rte_spinlock_unlock(&d->lock);
		return -EINVAL;
	}

	/* M2 (build-then-swap): build the NEW session first so a failure leaves
	 * the old SA untouched (ctl still holds the old one as last-known-good).
	 * Only after the new session exists do we tear the old one down and
	 * publish the new one -- no window where the dataplane has nothing. */
	int newidx = sa_free_slot(d);
	struct dp_sa *nd;
	if (newidx < 0) {
		rte_spinlock_unlock(&d->lock);
		return newidx;
	}
	nd = sa_at(d, (uint32_t)newidx);
	/* inbound: make room in the SAD before anything is published, so a
	 * failure leaves every existing SA as it was */
	if (inbound && d->sad_cap &&
	    (uint64_t)(d->sad_n + 1) * 4 > (uint64_t)d->sad_cap * 3 &&
	    sad_grow(d) < 0 && d->sad_n + 1 > d->sad_cap) {
		rte_spinlock_unlock(&d->lock);
		return -ENOMEM;
	}
	{
		struct dp_sa scratch;
		memset(&scratch, 0, sizeof(scratch));
		ret = dp_sa_init(d, &scratch, rsa, key, keylen, inbound);
		if (ret < 0) {
			rte_spinlock_unlock(&d->lock);
			return ret;
		}
		/* dp_sa_init marks scratch used; publish only after every
		 * field below is written (release store), never via this copy.
		 * A stale snapshot binding may still acquire-load nd->used, so
		 * copy around that byte instead of plain-storing it; it is
		 * already 0 on a free slot (ATOMICS A2). */
		scratch.idx = (uint32_t)newidx;
		memcpy(nd, &scratch, offsetof(struct dp_sa, used));
		memcpy((uint8_t *)nd + offsetof(struct dp_sa, used) + 1,
		    (const uint8_t *)&scratch + offsetof(struct dp_sa, used) + 1,
		    sizeof(*nd) - offsetof(struct dp_sa, used) - 1);
	}
	nd->spi = ntohl(rsa->spi);
	nd->proto = rsa->proto;
	nd->reqid = rsa->reqid;
	nd->dip = dip;
	nd->inbound = inbound;
	nd->natt = rsa->natt_type;
	nd->owner = tun_owner(d, sip, dip);
	/* iked's NAT-T ports (the peer's may be NAT-mapped); 0 -> 4500 */
	nd->natt_sport = rsa->natt_sport ? rsa->natt_sport :
	    rte_cpu_to_be_16(NATT_PORT);
	nd->natt_dport = rsa->natt_dport ? rsa->natt_dport :
	    rte_cpu_to_be_16(NATT_PORT);
	/* fields workers access atomically are written atomically */
	__atomic_store_n(&nd->bytes, 0, __ATOMIC_RELAXED);
	__atomic_store_n(&nd->hard_bytes, rsa->lft_hard_bytes, __ATOMIC_RELAXED);
	__atomic_store_n(&nd->hard_deadline, rsa->lft_hard_time ?
	    (uint64_t)time(NULL) + rsa->lft_hard_time : 0, __ATOMIC_RELAXED);
	__atomic_store_n(&nd->expire_kicked, 0, __ATOMIC_RELAXED);
	nd->gen = ++d->sa_gen;
	/* publish last: the worker only proceeds past `used` == 1 */
	__atomic_store_n(&nd->used, 1, __ATOMIC_RELEASE);
	d->sa_n++;

	/* Rebind policies before retiring the old session: a rekey switches
	 * egress to the newest SA with no window where the policy has none.
	 * A failed rebuild leaves the previous snapshot, whose bindings the
	 * worker re-validates by generation (stale => drop, never misuse). */
	(void)spd_rebuild(d);

	/* Inbound: point the (SPI, DIP) SAD key at the new session before the
	 * old one goes.  rte_hash_add_key_data on an existing key replaces its
	 * value, so during a same-SPI update every lookup returns the old or
	 * the new session, never a miss.  On failure the new SA is retired
	 * and the old one keeps serving. */
	if (inbound) {
		memset(&keyv, 0, sizeof(keyv));
		keyv.spi = ntohl(rsa->spi);
		keyv.dip = dip;
		if (d->verbose)
			fprintf(stderr, "r2dp-fwd: SA_ADD key spi=%08x dip=%08x "
			    "(rsa.spi=%08x raw dip=%08x)\n", ntohl(rsa->spi),
			    dip, rsa->spi, dip);
		/* SAD value = the ipsec session ptr.  One table: an add either
		 * maps the key or leaves it exactly as it was (on an existing
		 * key it swaps the value atomically), so a failure never
		 * leaves a key pointing at a slot about to be retired. */
		ret = rte_hash_add_key_data(d->sad, &keyv, &nd->sess);
		/* full despite the grow above: grow now and retry once rather
		 * than refuse the install (lossless: grow, don't fail) */
		if (ret == -ENOSPC && d->sad_cap && sad_grow(d) == 0)
			ret = rte_hash_add_key_data(d->sad, &keyv, &nd->sess);
		if (ret < 0) {
			/* published already: unlink, wait out readers, free */
			sa_slot_retire(d, nd, 0);
			d->sa_n--;
			(void)spd_rebuild(d);
			rte_spinlock_unlock(&d->lock);
			return ret;
		}
		if (idx < 0)
			d->sad_n++;
	}
	/* tear down the old same-SPI session (now that a replacement exists);
	 * its SAD key already maps to the new session */
	if (idx >= 0) {
		sa_slot_retire(d, sa_at(d, (uint32_t)idx), 0);
		d->sa_n--;
	}
	rte_spinlock_unlock(&d->lock);
	return 0;
}

/* ------------------------------------------------------------------ */
int
dpd_sa_add(struct fwd_dp *dp, int add, const struct r2dp_sa *sa,
    const void *blob, size_t blen)
{
	struct dpdk_priv *d = dp->priv;

	return sa_install(d, sa, blob, blen, !(add & 1),
	    (add & FWD_DP_SA_INBOUND) != 0);
}

/* dataplane vtable (process-static so it outlives the probe).  Not const:
 * the .caps callback fills dp->ops->caps_bits_* in place. */
int64_t
dpd_sa_bytes(struct fwd_dp *dp, uint32_t spi, uint32_t dip)
{
	struct dpdk_priv *d = dp->priv;
	int64_t v = -1;
	rte_spinlock_lock(&d->lock);
	for (uint32_t i = 0; i < d->sa_cap; i++) {
		struct dp_sa *x = sa_at(d, i);
		if (x->used && x->spi == spi && x->dip == dip) {
			v = (int64_t)__atomic_load_n(&x->bytes,
			    __ATOMIC_RELAXED);
			break;
		}
	}
	rte_spinlock_unlock(&d->lock);
	return v;
}

int
dpd_sa_set_hard_bytes(struct fwd_dp *dp, uint32_t spi, uint32_t dip,
    uint64_t hard)
{
	struct dpdk_priv *d = dp->priv;
	int rc = -ENOENT;
	rte_spinlock_lock(&d->lock);
	for (uint32_t i = 0; i < d->sa_cap; i++) {
		struct dp_sa *x = sa_at(d, i);
		if (x->used && x->spi == spi && x->dip == dip) {
			__atomic_store_n(&x->hard_bytes, hard, __ATOMIC_RELAXED);
			__atomic_store_n(&x->expire_kicked, 0, __ATOMIC_RELAXED);
			if (hard && __atomic_load_n(&x->bytes, __ATOMIC_RELAXED) >= hard)
				sa_mark_expired(d, x);
			rc = 0;
		}
	}
	rte_spinlock_unlock(&d->lock);
	return rc;
}

int
dpd_sa_set_hard_time(struct fwd_dp *dp, uint32_t spi, uint32_t dip,
    uint64_t deadline)
{
	struct dpdk_priv *d = dp->priv;
	int rc = -ENOENT;
	uint64_t now = (uint64_t)time(NULL);
	rte_spinlock_lock(&d->lock);
	for (uint32_t i = 0; i < d->sa_cap; i++) {
		struct dp_sa *x = sa_at(d, i);
		if (x->used && x->spi == spi && x->dip == dip) {
			__atomic_store_n(&x->hard_deadline, deadline, __ATOMIC_RELAXED);
			__atomic_store_n(&x->expire_kicked, 0, __ATOMIC_RELAXED);
			if (deadline && now >= deadline)
				sa_mark_expired(d, x);
			rc = 0;
		}
	}
	rte_spinlock_unlock(&d->lock);
	return rc;
}

/* ---- MIGRATE ---------------------------------------------------------- */
/* Move SAs and their tunnel policies to new endpoints in place (MOBIKE,
 * NAT mapping change).  Nothing is reinstalled: the rte_ipsec SA with its
 * sequence counter and replay window, the crypto session, the owning worker
 * and every op in flight on it stay exactly as they are.  What changes is
 * published the way everything else is here:
 *   - egress endpoints: a fresh immutable dp_ep per SA, release-stored; the
 *     worker loads it once per packet, so a packet leaves either wholly old
 *     or wholly new (ops in flight at the swap leave with the new ones);
 *   - inbound lookup key (spi, dst): the new key is added beside the old,
 *     both naming the same session, and the old one goes only after a grace
 *     period, so a lookup in flight at the swap still finds the session;
 *   - policies: new copies with the new tunnel endpoints, swapped in and
 *     bound in one SPD snapshot rebuild with the moved SAs, so no snapshot
 *     ever pairs a moved SA with an unmoved policy (no fail-closed gap).
 * Everything that can fail (allocation, SAD insert, the rebuild) happens
 * before the commit point and is undone on failure: all or nothing.
 * Workers never block; only this control thread waits for grace periods. */
struct mg_sa {
	struct dp_sa  *ds;
	struct dp_ep  *nep, *oep;
	uint32_t       src, dst, dip;       /* new values */
	uint32_t       osrc, odst, odip;    /* old values (rollback) */
	int32_t        newkey;              /* -1: none added; 1: added */
};
struct mg_sp {
	int32_t         slot;
	struct r2dp_sp *nsp, *osp;
	uint64_t        over;
};

static int
mg_v4(const struct r2dp_addr *a, uint32_t *out)
{
	if (a->family != R2DP_AF_INET4)
		return -EAFNOSUPPORT;
	memcpy(out, &a->addr[0], 4);
	return 0;
}

static void
mg_unkey(struct dpdk_priv *d, struct mg_sa *v, uint32_t n, int new_keys)
{
	for (uint32_t k = 0; k < n; k++) {
		struct rte_ipsec_sadv4_key key = { v[k].ds->spi,
		    new_keys ? v[k].dip : v[k].odip, 0 };
		int32_t pos;

		if (v[k].newkey != 1)
			continue;
		pos = rte_hash_del_key(d->sad, &key);
		if (pos >= 0)
			v[k].newkey = -(pos + 2);   /* freed after the grace period */
		else
			v[k].newkey = -1;
	}
}

static void
mg_freekeys(struct dpdk_priv *d, struct mg_sa *v, uint32_t n)
{
	for (uint32_t k = 0; k < n; k++)
		if (v[k].newkey <= -2)
			(void)rte_hash_free_key_with_position(d->sad,
			    -(v[k].newkey + 2));
}

int
dpd_migrate(struct fwd_dp *dp, const struct fwd_dp_migrate *mg)
{
	struct dpdk_priv *d = dp->priv;
	struct mg_sa *v = NULL;
	struct mg_sp *p = NULL;
	uint32_t nv = 0, np = 0;
	int ret = 0;

	v = calloc(mg->nsa ? mg->nsa : 1, sizeof(*v));
	p = calloc(mg->nsp ? mg->nsp : 1, sizeof(*p));
	if (!v || !p) {
		free(v);
		free(p);
		return -ENOMEM;
	}
	rte_spinlock_lock(&d->lock);
	/* 1. resolve and allocate; nothing is visible yet */
	for (uint32_t i = 0; i < mg->nsa; i++) {
		const struct r2dp_sa *o = &mg->sa_old[i], *n = &mg->sa_new[i];
		uint32_t odip, ndip, nsrc;
		struct mg_sa *e = &v[nv];

		if ((ret = mg_v4(&o->dst, &odip)) < 0 ||
		    (ret = mg_v4(&n->dst, &ndip)) < 0 ||
		    (ret = mg_v4(&n->src, &nsrc)) < 0)
			goto undo;
		if (n->natt_type != R2DP_NATT_NONE &&
		    n->natt_type != R2DP_NATT_ESPINUDP) {
			ret = -EOPNOTSUPP;
			goto undo;
		}
		for (uint32_t j = 0; j < d->sa_cap; j++) {
			struct dp_sa *x = sa_at(d, j);
			if (x->used && !x->zombie && x->spi == ntohl(o->spi) &&
			    x->proto == o->proto && x->dip == odip) {
				e->ds = x;
				break;
			}
		}
		if (!e->ds) {
			ret = -ENOENT;
			goto undo;
		}
		e->nep = malloc(sizeof(*e->nep));
		if (!e->nep) {
			ret = -ENOMEM;
			goto undo;
		}
		e->src = nsrc;
		e->dst = ndip;
		e->dip = ndip;      /* lookup key (spi, dst), both directions */
		e->osrc = e->ds->srca;
		e->odst = e->ds->dsta;
		e->odip = e->ds->dip;
		e->oep = e->ds->ep;
		e->newkey = -1;
		e->nep->src = nsrc;
		e->nep->dst = ndip;
		e->nep->natt = n->natt_type;
		e->nep->sport = n->natt_sport ? n->natt_sport :
		    rte_cpu_to_be_16(NATT_PORT);
		e->nep->dport = n->natt_dport ? n->natt_dport :
		    rte_cpu_to_be_16(NATT_PORT);
		nv++;
	}
	for (uint32_t i = 0; i < mg->nsp; i++) {
		struct mg_sp *e = &p[np];

		e->slot = -1;
		for (uint32_t j = 0; j < d->sp_cap; j++) {
			const struct r2dp_sp *x = sp_at(d, j)->sp;
			if (x && x->slid == mg->sp_new[i].slid) {
				e->slot = (int32_t)j;
				break;
			}
		}
		if (e->slot < 0) {
			ret = -ENOENT;
			goto undo;
		}
		e->nsp = malloc(sizeof(*e->nsp));
		if (!e->nsp) {
			ret = -ENOMEM;
			goto undo;
		}
		*e->nsp = mg->sp_new[i];
		np++;
	}
	/* 2. inbound keys: add (spi, new dst) beside the old key.  A key
	 * already naming another SA is a conflict, not something to steal. */
	for (uint32_t k = 0; k < nv; k++) {
		struct rte_ipsec_sadv4_key key = { v[k].ds->spi, v[k].dip, 0 };
		void *cur = NULL;
		int r;

		if (!v[k].ds->inbound || v[k].dip == v[k].odip)
			continue;
		if (rte_hash_lookup_data(d->sad, &key, &cur) >= 0) {
			ret = cur == &v[k].ds->sess ? 0 : -EEXIST;
			if (ret)
				goto unkey;
			continue;
		}
		r = rte_hash_add_key_data(d->sad, &key, &v[k].ds->sess);
		/* lossless: a full table grows, it does not refuse the move.
		 * sad_grow re-keys from dp_sa.dip (still the old key) and the
		 * new keys added so far are re-added below. */
		if (r == -ENOSPC && d->sad_cap && sad_grow(d) == 0) {
			for (uint32_t q = 0; q < k; q++)
				if (v[q].newkey == 1) {
					struct rte_ipsec_sadv4_key kq =
					    { v[q].ds->spi, v[q].dip, 0 };
					if (rte_hash_add_key_data(d->sad, &kq,
					    &v[q].ds->sess) < 0)
						v[q].newkey = -1;
				}
			r = rte_hash_add_key_data(d->sad, &key, &v[k].ds->sess);
		}
		if (r < 0) {
			ret = r;
			goto unkey;
		}
		v[k].newkey = 1;
	}
	for (uint32_t k = 0; k < nv; k++)
		if (v[k].ds->inbound && v[k].dip != v[k].odip && v[k].newkey != 1) {
			struct rte_ipsec_sadv4_key key = { v[k].ds->spi, v[k].dip, 0 };
			void *cur = NULL;
			if (rte_hash_lookup_data(d->sad, &key, &cur) < 0 ||
			    cur != &v[k].ds->sess) {
				ret = -ENOMEM;   /* lost across a growth */
				goto unkey;
			}
		}
	/* 3. publish the endpoints and the policy copies, then bind them all
	 * in one snapshot */
	for (uint32_t k = 0; k < nv; k++) {
		__atomic_store_n(&v[k].ds->ep, v[k].nep, __ATOMIC_RELEASE);
		__atomic_store_n(&v[k].ds->srca, v[k].src, __ATOMIC_RELAXED);
		__atomic_store_n(&v[k].ds->dsta, v[k].dst, __ATOMIC_RELAXED);
		v[k].ds->dip = v[k].dip;
	}
	for (uint32_t k = 0; k < np; k++) {
		struct dp_sp_ent *e = sp_at(d, (uint32_t)p[k].slot);
		p[k].osp = e->sp;
		p[k].over = e->ver;
		e->ver = ++d->sp_ver;
		__atomic_store_n(&e->sp, p[k].nsp, __ATOMIC_RELEASE);
	}
	if (spd_rebuild_ex(d, np ? 1 : 0) < 0) {
		/* the workers still run the previous snapshot: put it all back */
		for (uint32_t k = 0; k < np; k++) {
			struct dp_sp_ent *e = sp_at(d, (uint32_t)p[k].slot);
			e->ver = p[k].over;
			__atomic_store_n(&e->sp, p[k].osp, __ATOMIC_RELEASE);
		}
		for (uint32_t k = 0; k < nv; k++) {
			__atomic_store_n(&v[k].ds->ep, v[k].oep, __ATOMIC_RELEASE);
			__atomic_store_n(&v[k].ds->srca, v[k].osrc, __ATOMIC_RELAXED);
			__atomic_store_n(&v[k].ds->dsta, v[k].odst, __ATOMIC_RELAXED);
			v[k].ds->dip = v[k].odip;
		}
		ret = -ENOMEM;
		goto unkey;
	}
	/* 4. commit: the old inbound keys go, then (after a grace period no
	 * worker can still be using them) old endpoint copies, old policy
	 * copies and the old key slots are freed */
	for (uint32_t k = 0; k < nv; k++) {
		struct rte_ipsec_sadv4_key key = { v[k].ds->spi, v[k].odip, 0 };
		int32_t pos;

		v[k].newkey = -1;
		if (!v[k].ds->inbound || v[k].dip == v[k].odip)
			continue;
		pos = rte_hash_del_key(d->sad, &key);
		if (pos >= 0)
			v[k].newkey = -(pos + 2);
	}
	if (d->rcu)
		r2dp_qsbr_sync(d->rcu);
	mg_freekeys(d, v, nv);
	for (uint32_t k = 0; k < nv; k++)
		free(v[k].oep);
	for (uint32_t k = 0; k < np; k++)
		free(p[k].osp);
	d->n_migrate += nv;
	rte_spinlock_unlock(&d->lock);
	free(v);
	free(p);
	return 0;
unkey:
	mg_unkey(d, v, nv, 1);
	if (d->rcu)
		r2dp_qsbr_sync(d->rcu);
	mg_freekeys(d, v, nv);
undo:
	rte_spinlock_unlock(&d->lock);
	for (uint32_t k = 0; k < mg->nsa; k++)
		free(v[k].nep);
	for (uint32_t k = 0; k < mg->nsp; k++)
		free(p[k].nsp);
	free(v);
	free(p);
	return ret;
}

/* Recover the dp_sa owning an ipsec session handed back by the SAD. */
struct dp_sa *
sa_of_sess(struct dpdk_priv *d, struct rte_ipsec_session *ss)
{
	struct dp_sa *ds = (struct dp_sa *)((uint8_t *)ss -
	    offsetof(struct dp_sa, sess));

	return ds->idx < sa_cap(d) && sa_at(d, ds->idx) == ds ? ds : NULL;
}


#endif /* R2DP_HAVE_DPDK */
