#!/bin/sh
# p4_spec_check: structural checks on the generated SWX spec (p4/r2dp.out)
# that pin down how p4c-dpdk lowered the P4 program's safety decisions.
# Defensive regression for P4 review P3/P7/P9: these are properties of
# the compiled artifact, checked without traffic.
#   p4_spec_check.sh SPEC
SPEC=$1
fails=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; fails=$((fails + 1)); }
A=$(mktemp); trap 'rm -f "$A"' EXIT
sed -n '/^apply {/,/^}/p' "$SPEC" >"$A"
has() { grep -Eq "$1" "$A"; }

# SWX rx keeps metadata from the previous packet: every decision field is
# reset before the parser reads anything.
for f in next_hop_id bypass nat_marker is_esp l4_unparsed decrypt_ok ip_malformed; do
	awk '/extract h\./{exit} 1' "$A" | grep -q "mov m.local_metadata_$f 0x0" \
		&& ok "metadata $f reset per packet" || bad "metadata $f not reset before parsing"
done
# A valid-IPv4 test immediately followed by an unconditional drop would
# drop every IPv4 frame (seen when `ihl < 5` sat in the control block).
awk '/jmpnv [A-Z_0-9]+ h.ipv4$/{getline n; if (n ~ /^\tdrop$/) {print; exit 1}}' "$A" \
	&& ok "no unconditional IPv4 drop" || bad "an IPv4-valid branch drops unconditionally"
# P9: IHL 5 and offset 0 gate the L4 parse; IHL < 5 is flagged malformed.
has "jmpeq MAINPARSERIMPL_PARSE_IPV4_FRAG m.MainParserT_parser_tmp(_[0-9]+)? 0x5" \
	&& ok "L4 parsed only for IHL 5" || bad "no IHL 5 gate before L4"
has "and m.MainParserT_parser_tmp_[0-9]+ 0x1FFF" \
	&& ok "fragment offset checked before L4" || bad "no fragment-offset gate"
has "MAINPARSERIMPL_IP_MALFORMED :	mov m.local_metadata_ip_malformed 0x1" \
	&& ok "IHL < 5 flagged" || bad "IHL < 5 not flagged"
# P9: UDP/4500 shorter than 16 bytes (the 1-byte NAT keepalive) is
# classified before the 4-byte lookahead.
awk '/MAINPARSERIMPL_NAT_LEN :/{n=1} n&&/lookahead/{exit 0} n&&/jmpeq MAINPARSERIMPL_ACCEPT m.tmpMask(_[0-9]+)? 0x0/{f=1} END{exit !f}' "$A" \
	&& ok "short UDP/4500 accepted before lookahead" || bad "keepalive length check missing"
# P3/P7: after a successful decrypt the only tables are decrypt_spd_table
# then next_hop_table with next hop 1 (inner leg); never routing_table.
awk '/table decrypt_spd_table/{d=1; next} d&&/table /{print; exit}' "$A" | grep -q "table next_hop_table" \
	&& ok "decrypt path: decrypt_spd_table then next_hop_table" || bad "decrypt path does not go decrypt_spd_table -> next_hop_table"
awk '/table decrypt_spd_table/{d=1} d&&/mov m.local_metadata_next_hop_id/{print; exit}' "$A" | grep -q "0x1$" \
	&& ok "decrypted packets use next hop 1 (inner)" || bad "decrypted packets not pinned to the inner hop"
grep -A12 "^table decrypt_spd_table" "$SPEC" | grep -q "default_action drop.* const" \
	&& ok "decrypt_spd_table defaults to drop" || bad "decrypt_spd_table default is not drop"
[ $fails = 0 ] && echo "p4_spec_check: OK" || { echo "p4_spec_check: $fails failures"; exit 1; }
