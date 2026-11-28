// SPDX-FileCopyrightText: 2023 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// r2dp P4 backend — first behavior (PNA arch, compiled by p4c-dpdk --arch pna).
//
// Structure modeled on p4c's backends/dpdk/examples/ipsec.p4 (Copyright 2023
// Intel Corporation, Apache-2.0).
//
// It targets the same SPD/SAD contract as the r2dp DPDK backend
// (fwd/dp_dpdk.c) behind the same r2dp socket.
//
// Behavior (2026-11-07, §8): inbound/outbound NON-ESP frames (IKE UDP/500,
// ARP, plaintext) are NOT dropped — they forward clear (IPv4 routes by dst,
// non-IP ARP is forced inner/outer via next_hop_preserve ids 2/3).  UDP/4500
// is demuxed per RFC 3948: a 1-byte NAT-keepalive (classified by UDP length)
// and the 4-byte zero non-ESP marker (IKE) are forwarded clear; a non-zero
// SPI is ESP-in-UDP.  SAD is exact (ipv4.dst_addr, spi);
// SPD is a WILDCARD (ternary) table on (src_addr, dst_addr, protocol) with
// prefix/ANY selectors + per-rule priority — SAD's exact key is correct;
// the remaining scoped limits are the inbound miss action `drop` (NOT the
// DPDK backend's DR_NO_SA_IN counter) and no selector ports.  Do not
// reintroduce the pre-§8 IKE/ARP drops or
// the blanket "every UDP/4500 is ESP" parse.
//
// The tables below are populated from the r2dp control plane (SA_ADD/SP_ADD ->
// rte_swx_ctl_* table entries + rte_swx_ipsec_sa_add), mapping fwd_dp_ops:
// sa_add/sp_add/sa_del/sp_del/start/stop (see fwd/dp.h).
//
// Compile:  p4c-dpdk --arch pna r2dp.p4 -o r2dp.out   (NOT `p4c --target dpdk`:
// the p4c driver only registers dpdk-psa; use the standalone build/backends/
// dpdk/p4c-dpdk binary, p4c-dpdk itself picks arch pna|psa).
#include <core.p4>
#include <dpdk/pna.p4>

// Direction: the NIC reports whether a frame arrived from the wire (NET_TO_HOST
// == inbound / decrypt) or is being transmitted (HOST_TO_NET == outbound /
// encrypt).  Both legs live in the one control block, split on this.
#define inbound(meta)  (istd.direction == PNA_Direction_t.NET_TO_HOST)
#define outbound(meta) (istd.direction == PNA_Direction_t.HOST_TO_NET)

// ------------------------------------------------------------------ headers
header ethernet_t {
    bit<48> dst_addr;
    bit<48> src_addr;
    bit<16> ether_type;
}

#define ETHERNET_ETHERTYPE_IPV4 0x0800
#define ETHERNET_ETHERTYPE_ARP  0x0806

// ARP (RFC 826): two 4-byte addresses + two 2-byte codes, so the whole
// grouped header is 28 bytes.  Parsed only so an ARP frame is NOT dropped:
// it is forwarded clear (non-ESP inbound), never offered to the SAD.
header arp_t {
    bit<16> htype;
    bit<16> ptype;
    bit<8>  hlen;
    bit<8>  plen;
    bit<16> oper;
    bit<48> sha;
    bit<32> spa;
    bit<48> tha;
    bit<32> tpa;
}

header ipv4_t {
    bit<4>  version;
    bit<4>  ihl;
    bit<6>  dscp;
    bit<2>  ecn;
    bit<16> total_length;
    bit<16> identification;
    bit<3>  flags;
    bit<13> fragment_offset;
    bit<8>  ttl;
    bit<8>  protocol;
    bit<16> header_checksum;
    bit<32> src_addr;
    bit<32> dst_addr;
}

#define IP_PROTOCOL_ESP 0x32
#define IP_PROTOCOL_UDP 0x11

// ESP-in-UDP (NAT-T, RFC 3948): the outer UDP header carries ESP on UDP/4500.
// A UDP/4500 IKE message begins with a 32-bit zero "non-ESP marker" where
// the ESP SPI would be; a NAT-keepalive is a single 0xFF byte and is told
// apart by the UDP length before any lookahead (parser state nat_len).  We parse the candidate SPI via lookahead and treat a zero
// marker as non-ESP (forwarded clear); a non-zero SPI is ESP-in-UDP.
header udp_t {
    bit<16> src_port;
    bit<16> dst_port;
    bit<16> length;
    bit<16> checksum;
}

#define UDP_DST_ESP 4500
#define UDP_DST_IKE 500

header esp_t {
    bit<32> spi;
    bit<32> seq;
}

struct headers_t {
    ethernet_t ethernet;
    arp_t      arp;
    ipv4_t     ipv4;
    udp_t      udp;
    esp_t      esp;
}

// ----------------------------------------------------------------- metadata
struct metadata_t {
    bit<32> next_hop_id;
    bit<32> bypass;    /* 1 = forward clear (IKE/plaintext), not IPSEC */
    bit<32> nat_marker;/* UDP/4500 first-4: 0 = non-ESP, else ESP SPI */
    bit<32> is_esp;    /* 1 = this frame carries ESP (direct or UDP/4500) */
    bit<32> l4_unparsed;/* 1 = IHL != 5 or a non-first fragment: the bytes
                         * after the 20-byte IPv4 header are NOT an L4
                         * header, so no UDP/ESP field was read (P9) */
    bit<32> decrypt_ok;/* 1 = decrypted inner matched an IN PROTECT (P3) */
    bit<32> ip_malformed;/* 1 = IPv4 IHL < 5 (P9) */
}

// ------------------------------------------------------------------ extern
ipsec_accelerator() ipsec;

// ------------------------------------------------------------------ parser
parser MainParserImpl(packet_in pkt, out headers_t hdrs, inout metadata_t meta,
                      in pna_main_parser_input_metadata_t istd) {
    bool from_ipsec;
    ipsec_status status;

    state start {
        /* The SWX target does not clear metadata between packets (rx only
         * resets header validity), so every per-packet decision field is
         * reset here; otherwise one packet's bypass / decrypt_ok / parse
         * flags would steer the next packet on the same worker. */
        meta.next_hop_id = 0;
        meta.bypass = 0;
        meta.nat_marker = 0;
        meta.is_esp = 0;
        meta.l4_unparsed = 0;
        meta.decrypt_ok = 0;
        meta.ip_malformed = 0;
        from_ipsec = ipsec.from_ipsec(status);
        transition select(from_ipsec) {
            true   : parse_ipv4;       /* post-decrypt inner packet */
            default: parse_ethernet;   /* wire frame */
        }
    }

    state parse_ethernet {
        pkt.extract(hdrs.ethernet);
        transition select(hdrs.ethernet.ether_type) {
            ETHERNET_ETHERTYPE_IPV4 : parse_ipv4;
            ETHERNET_ETHERTYPE_ARP  : parse_arp;
            default                 : accept;
        }
    }

    state parse_arp {
        pkt.extract(hdrs.arp);
        transition accept;   /* forwarded clear; never offered to the SAD */
    }

    /* P9: only a basic 20-byte IPv4 header (IHL 5) that is not a non-first
     * fragment has its L4 header right after it.  Anything else is NOT
     * parsed further: the options / fragment payload stay in the packet
     * payload untouched, meta.l4_unparsed records it, and the control
     * block decides explicitly (inbound ESP: dropped; UDP: clear path).
     * Never read option or fragment bytes as an SPI or a port. */
    state parse_ipv4 {
        pkt.extract(hdrs.ipv4);
        transition select(hdrs.ipv4.ihl) {
            5        : parse_ipv4_frag;
            0 &&& 0xc: ip_malformed;   /* IHL 0..3 */
            4        : ip_malformed;
            default  : l4_unparsed;    /* IHL 6..15: options */
        }
    }

    state ip_malformed {
        meta.ip_malformed = 1;
        transition accept;
    }

    state parse_ipv4_frag {
        transition select(hdrs.ipv4.fragment_offset) {
            0       : parse_l4;
            default : l4_unparsed;
        }
    }

    state l4_unparsed {
        meta.l4_unparsed = 1;
        transition accept;
    }

    state parse_l4 {
        transition select(hdrs.ipv4.protocol) {
            IP_PROTOCOL_ESP : set_esp;
            IP_PROTOCOL_UDP : parse_udp;
            default         : accept;    /* e.g. ICMP / IKE on 500 */
        }
    }

    state parse_udp {
        pkt.extract(hdrs.udp);
        transition select(hdrs.udp.dst_port) {
            UDP_DST_ESP : nat_len;     /* ESP-in-UDP vs non-ESP forms */
            default     : accept;      /* IKE (500) / plaintext UDP */
        }
    }

    /* RFC 3948 s2.3: a NAT-keepalive is a UDP/4500 datagram with a single
     * 0xFF payload byte (UDP length 9).  It is neither the 4-byte zero
     * non-ESP marker nor an SPI, and a 4-byte lookahead on it would read
     * frame padding, so it is classified by length before any lookahead
     * and forwarded clear like the zero-marker form (P9).  Any datagram
     * too short to hold an ESP header (SPI + sequence) is likewise not
     * ESP. */
    state nat_len {
        transition select(hdrs.udp.length) {
            0 &&& 0xfff0 : accept;     /* UDP length < 16: never ESP */
            default      : nat_demux;
        }
    }

    /* RFC 3948 demux: a UDP/4500 datagram with a zero first-32-bits is the
     * non-ESP marker (NAT-T keepalive / IKE behind NAT), forwarded clear.
     * A non-zero first-32-bits is the ESP SPI of an ESP-in-UDP packet. */
    state nat_demux {
        meta.nat_marker = pkt.lookahead<bit<32>>();
        transition select(meta.nat_marker) {
            0       : accept;           /* non-ESP marker -> clear */
            default : set_esp;          /* ESP SPI -> parse ESP */
        }
    }

    state set_esp {
        meta.is_esp = 1;
        transition parse_esp;
    }

    state parse_esp {
        pkt.extract(hdrs.esp);
        transition accept;
    }
}

// ---------------------------------------------------------------- precontrol
control PreControlImpl(in headers_t hdr, inout metadata_t meta,
                       in pna_pre_input_metadata_t istd,
                       inout pna_pre_output_metadata_t ostd) {
    apply { }
}

// ------------------------------------------------------------ main control
control MainControlImpl(inout headers_t hdrs, inout metadata_t meta,
                        in pna_main_input_metadata_t istd,
                        inout pna_main_output_metadata_t ostd) {

    action ipsec_enable(bit<32> sa_index) {
        ipsec.enable();
        ipsec.set_sa_index<bit<32>>(sa_index);
        hdrs.ethernet.setInvalid();
    }
    action ipsec_bypass() {
        meta.bypass = 1;
        ipsec.disable();
    }
    action drop() {
        drop_packet();
    }

    /* Inbound SAD: (outer dst, esp spi) -> the SA the ipsec extern decrypts
     * with.  A miss runs the const default `drop`; note this is NOT the DPDK
     * backend's DR_NO_SA_IN drop-counter (see header/PLAN §8). */
    table inbound_table {
        key = {
            hdrs.ipv4.dst_addr : exact;
            hdrs.esp.spi       : exact;
        }
        actions = { ipsec_enable; ipsec_bypass; drop; }
        const default_action = drop;
    }

    /* SPD (outbound): bind the OUT PROTECT policy (selector -> egress SA) or
     * bypass/discard.  Mirrors SP_ADD/SP_DEL -> policy_table in ipsec.spec. */
    action ipsec_protect(bit<32> sa_index) {
        ipsec.enable();
        ipsec.set_sa_index<bit<32>>(sa_index);
        hdrs.ethernet.setInvalid();
    }
    action spd_bypass() {
        meta.bypass = 1;
        ipsec.disable();
    }
    action spd_discard() {
        drop_packet();
    }
    table outbound_table {
        /* WILDCARD (ternary) SPD.  p4c-dpdk lowers `ternary` to the SWX
         * `wildcard`/ACL match type.  The control plane (p4_spd_key_image in
         * fwd/dp_p4.c) installs the ACL key image GAP-AWARE, NOT packed:
         * [protocol@0][checksum-gap@1-2][src@3-6][dst@7-10] (key_size 11) in
         * NETWORK order, because SWX builds key_mask0 from real IPv4 header
         * byte offsets.  `rte_acl` returns the highest-priority match and the
         * wildcard table sets priority = RTE_ACL_MAX_PRIORITY - key_priority,
         * so p4_spd_prio gives the LOWEST value to the most-specific rule
         * (0 for /32,/32 concrete-proto).  Full-mask entries equal the old
         * exact table; prefix/ANY mask bits off via key_mask. */
        key = {
            hdrs.ipv4.protocol : ternary;
            hdrs.ipv4.src_addr : ternary;
            hdrs.ipv4.dst_addr : ternary;
        }
        actions = { ipsec_protect; spd_bypass; spd_discard; drop; }
        const default_action = spd_bypass;
    }

    /* Routing / next hop: send the (possibly IPSEC-processed) frame out the
     * right port with the outer L2 header.  port 0 = outer (encrypted) net,
     * port 1 = inner (plaintext) net; the runtime maps this to a ring/port. */
    action next_hop_set(bit<48> dst_addr, bit<48> src_addr,
                        bit<16> ether_type, bit<32> port_id) {
        hdrs.ethernet.setValid();
        hdrs.ethernet.dst_addr   = dst_addr;
        hdrs.ethernet.src_addr   = src_addr;
        hdrs.ethernet.ether_type = ether_type;
        send_to_port((PortId_t)port_id);
    }
    action next_hop_id_set(bit<32> next_hop_id) {
        meta.next_hop_id = next_hop_id;
    }
    /* Clear-forward that preserves the incoming frame unchanged (non-IP /
     * ARP / control-plane traffic): only the target port is set, ethernet
     * kept intact so ARP keeps ethertype 0x0806. */
    action next_hop_preserve(bit<32> port_id) {
        send_to_port((PortId_t)port_id);
    }
    table routing_table {
        key = { hdrs.ipv4.dst_addr : lpm; }
        actions = { next_hop_id_set; drop; }
        const default_action = next_hop_id_set(0);
    }
    table next_hop_table {
        key = { meta.next_hop_id : exact; }
        actions = { next_hop_set; next_hop_preserve; drop; }
        const default_action = drop;
    }

    /* Inbound SPD (RFC 4301 fail-closed): a CLEAR (non-ESP) inbound IPv4
     * frame whose selector matches an inbound PROTECT policy must be dropped,
     * not clear-forwarded -- otherwise unauthenticated cleartext matching a
     * protected inner flow would leak into the inner net.  Keyed on the inner
     * selector (proto, src, dst) exactly like outbound_table (same
     * p4_spd_key_image gap-aware layout in fwd/dp_p4.c).  Rows are
     * programmed from IN policies (sp-add slid=* dir=in): PROTECT/DISCARD ->
     * ipsec_require (drop), BYPASS -> spd_bypass (clear-forward).  IKE /
     * ARP / NAT-T keepalive, which carry tunnel-endpoint or non-IP
     * addresses that do not match an inner PROTECT selector, are unaffected
     * and still clear-forward (default spd_bypass).
     *
     * Declared AFTER next_hop_table so the runtime table IDs assigned by
     * p4c-dpdk/SWX keep the control plane's hard-coded table indices stable
     * (inbound=0, outbound=1, routing=2, next_hop=3, inbound_spd=4); the
     * control plane programs it as table 4. */
    action ipsec_require() {
        drop_packet();
    }
    table inbound_spd_table {
        key = {
            hdrs.ipv4.protocol : ternary;
            hdrs.ipv4.src_addr : ternary;
            hdrs.ipv4.dst_addr : ternary;
        }
        actions = { ipsec_require; spd_bypass; drop; }
        const default_action = spd_bypass;
    }

    /* Post-decrypt inner-selector authorisation (P3, RFC 4301 s5.2):
     * a successfully decrypted inner packet is forwarded only if its
     * (proto, src, dst) matches an IN PROTECT policy; everything else --
     * no IN policy, a BYPASS/DISCARD policy, or no match -- is dropped
     * (const default).  Programmed by fwd/dp_p4.c p4_inspd_bind from the
     * same IN policies and key image as inbound_spd_table.  The extern
     * does not hand the decrypting SA back to the pipeline, so this binds
     * the inner selector to the set of IN PROTECT policies, not to the
     * one SA that decrypted the packet. */
    action decrypt_permit() {
        meta.decrypt_ok = 1;
    }
    table decrypt_spd_table {
        key = {
            hdrs.ipv4.protocol : ternary;
            hdrs.ipv4.src_addr : ternary;
            hdrs.ipv4.dst_addr : ternary;
        }
        actions = { decrypt_permit; drop; }
        const default_action = drop;
    }

    apply {
        /* Classified in the parser: p4c-dpdk v1.2.5.19 lowers an
         * `ihl < 5` test here to an unconditional drop of every IPv4
         * frame, so do not move this comparison into the control. */
        if (meta.ip_malformed == 1) {
            drop_packet();                 /* malformed IPv4 (P9) */
        } else if (inbound(meta)) {
            ipsec_status status;

            if (!ipsec.from_ipsec(status)) {
                // Pre-decrypt: an inbound ESP frame -> SAD -> ipsec extern.
                // Non-ESP inbound (IKE/ARP/plaintext) forwards clear, never
                // dropped: IPv4 routes by destination IP (the routing LPM,
                // not 10/8 in general, decides the leg); non-IP (ARP) is
                // forced inner via next_hop id 2.
                if (hdrs.ipv4.isValid() && meta.l4_unparsed == 1 &&
                    hdrs.ipv4.protocol == IP_PROTOCOL_ESP) {
                    /* P9: ESP with IPv4 options, or a non-first fragment:
                     * the SPI is not at IP+20 and the extern assumes a
                     * 20-byte outer header.  Refuse it rather than look
                     * up option/fragment bytes as an SPI (no reassembly
                     * here).  UDP in the same forms is never demuxed as
                     * NAT-T (no port is read); it takes the clear path
                     * below, so IP-fragmented IKE still passes and the
                     * fail-closed inbound SPD still applies. */
                    drop_packet();
                } else if (hdrs.ipv4.isValid() && hdrs.esp.isValid()) {
                    inbound_table.apply();
                    if (meta.bypass == 1) {
                        routing_table.apply();
                        next_hop_table.apply();
                    }
                    // else: ipsec extern consumes the frame (decrypt).
                } else {
                    /* Non-ESP inbound (IKE/plaintext/UDP/ARP): forward clear,
                     * never drop -- EXCEPT RFC 4301 fail-closed: a CLEAR
                     * frame whose selector matches an INBOUND PROTECT policy
                     * (inbound_spd_table) is dropped, never forwarded into a
                     * protected inner net.  spd_bypass / the wildcard default
                     * (IKE, ARP, control, non-protected traffic) clear-forward
                     * as before.  IPv4 routes by destination IP (10/8 -> inner
                     * in this lab; the routing LPM decides the leg, so an IKE
                     * dst outside 10/8 egresses outer) -- \"route, don't drop\",
                     * NOT a forced-inner guarantee.  non-IP (ARP) -> next_hop
                     * id 2 = next_hop_preserve(inner), keeps the original L2. */
                    if (hdrs.ipv4.isValid()) {
                        inbound_spd_table.apply();
                        if (meta.bypass == 1) {
                            routing_table.apply();
                            next_hop_table.apply();
                        }   /* ipsec_require matched: drop_packet, no route */
                    } else {
                        meta.next_hop_id = 2;
                        next_hop_table.apply();
                    }
                }
            } else {
                // Post-decrypt: the plaintext inner exits on the inner leg
                // only (P7: never the routing table, whose default is the
                // outer leg), and only when an IN PROTECT policy
                // authorises its selector (P3, default deny).
                if (status == ipsec_status.IPSEC_SUCCESS) {
                    decrypt_spd_table.apply();
                    if (meta.decrypt_ok == 1) {
                        meta.next_hop_id = 1;   /* inner leg */
                        next_hop_table.apply();
                    }
                } else {
                    drop_packet();       /* crypto / replay failure */
                }
            }
        } else {
            // Outbound (egress): SPD -> encrypt if PROTECT, else clear.
            ipsec_status status;

            if (!ipsec.from_ipsec(status)) {
                if (hdrs.ipv4.isValid()) {
                    outbound_table.apply();
                    if (meta.bypass == 1) {
                        routing_table.apply();
                        next_hop_table.apply();
                    }
                } else {
                    /* non-IP (ARP): clear-forward to outer leg, frame
                     * preserved via next_hop id 3 (next_hop_preserve->outer). */
                    meta.next_hop_id = 3;
                    next_hop_table.apply();
                }
            } else {
                // Post-encrypt: give the outer frame its L2 + port.
                if (status == ipsec_status.IPSEC_SUCCESS) {
                    routing_table.apply();
                    next_hop_table.apply();
                } else {
                    drop_packet();
                }
            }
        }
    }
}

// -------------------------------------------------------------- deparser
control MainDeparserImpl(packet_out pkt, in headers_t hdrs, in metadata_t meta,
                         in pna_main_output_metadata_t ostd) {
    apply {
        pkt.emit(hdrs.ethernet);
        pkt.emit(hdrs.arp);
        pkt.emit(hdrs.ipv4);
        pkt.emit(hdrs.udp);
        pkt.emit(hdrs.esp);
    }
}

// ------------------------------------------------------------------ package
PNA_NIC(MainParserImpl(), PreControlImpl(), MainControlImpl(), MainDeparserImpl()) main;
