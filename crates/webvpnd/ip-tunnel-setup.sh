#!/bin/sh
# Sets a Linux node up for webvpnd's IP tunnels, or takes that setup down. Run it as root, before the relay starts:
# the relay itself needs no privilege, it only opens the device this makes for its user. When IPv4 forwarding is off,
# up turns it on for the whole host, which then routes between all of its interfaces and not only the device's, and
# down leaves it on. Where forwarding is on already, the right to change the network (CAP_NET_ADMIN) and /dev/net/tun
# are all the script needs. It does not raise net.core.rmem_max, which the relay's WebTransport socket needs raised to
# carry tunnels well: set that on the node itself.
#
#   ip-tunnel-setup.sh up      makes the device and its rules
#   ip-tunnel-setup.sh down    removes them
#
# Both are safe to run again. up again with the same values keeps the table, what it counts and the timeouts of the
# connections the kernel tracks. With another pool, public ports, block size, ceiling or own addresses, or with any
# change to the rules text this script loads, its comments included, as a new version may bring, it loads the table
# again, which counts from nothing and puts the connections open at that moment back on the node's timeouts. A new MTU
# is set on the device and keeps the table. A new user takes effect only after down, since up keeps a device that
# exists, with its owner. A new device name makes a second device and table beside the first. down leaves the
# connections the kernel tracks for the pool, which no ceiling counts any more, for up to the node's timeouts, for an
# open TCP connection 5 days by default, which some container platforms set to 1 day: conntrack -D --orig-src ADDRESS
# and conntrack -D --reply-src ADDRESS clear those of a tunnel address. To change a setting, run down, then up, with the
# relay stopped. Coming from an earlier version: up now reads WEBVPN_OWN_ADDRESSES, and refuses a range of public ports
# and a local port range that an earlier version took, as the variables below say. Going back to an earlier version of
# this script starts with down as well: an earlier version may leave the device in the interface group (see
# WEBVPN_OWN_ADDRESSES) under rules that let other setups' tunnels reach its tunnels at every address of the host. Run
# down only with the relay stopped: a relay whose device went away refuses every new tunnel until it restarts, even once
# up made the device again. Set with variables:
#
#   WEBVPN_IP_DEVICE   the TUN device's name, as the relay is given it. Default: webvpn0
#   WEBVPN_IP_POOL     the device's IPv4 network, as the relay is given it, such as 198.18.0.0/28. Required for up.
#                      The device takes its first host address; the relay gives the others to tunnels.
#   WEBVPN_IP_USER     the user the relay runs as, a name or a number, which owns the device. Required for up: a
#                      device with no owner is open to every local user.
#   WEBVPN_IP_MTU      the device's MTU, at least 1280. Default: 1500
#   WEBVPN_IP_FLOWS_PER_ADDRESS
#                      the open connections the kernel tracks that one tunnel address opens, past which a new one is
#                      dropped, and apart from those, the connections to its public ports. Default: 4096. The relay
#                      keeps at most 3584 flows a tunnel and forgets flows past that, so an answer on a forgotten
#                      flow never reaches the client anyway: the default sits a little above, so that the relay's own
#                      bound acts first. Those connections outlast their tunnel, so the pool's tunnel addresses times
#                      this, plus the addresses that hold public ports times it, is what the tunnels' open connections
#                      can take of the kernel's table, which every program on the node shares: up refuses more than
#                      half of nf_conntrack_max. It counts only its own pool: on a host with several setups, size their
#                      pools and ceilings so that together they stay under half. A TCP connection stops counting once
#                      it closes. The kernel keeps it for the node's TIME_WAIT timeout
#                      (nf_conntrack_tcp_timeout_time_wait, 2 minutes by default), as it keeps every closed connection
#                      on the node. So an address that opens and closes connections fast holds more. The packets each
#                      ceiling drops are counted, for all addresses together, in the table's counters flows_over_ceiling
#                      and inbound_over_ceiling: nft list counters table inet webvpn_webvpn0, for the default device.
#   WEBVPN_IP_PORTS    the tunnels' public ports, as the relay is given them: a range written first-last, such as
#                      20000-20103 for the 13 tunnel addresses of a /28 pool. Unset, tunnels have none. The pool's k-th
#                      tunnel address, from 0 at the pool's second host address, holds the ports first + k * size to
#                      first + (k + 1) * size - 1, and the range ends at the last address's block, first + addresses *
#                      size - 1: up refuses, as the relay does, any other end. A TCP or UDP packet from outside the
#                      tunnels to one of the node's addresses on one of those ports goes to the address that holds it,
#                      on the same port. A TCP connection there begins only with a SYN without ACK: any other segment
#                      that belongs to no connection the node tracks goes to no tunnel, as the relay drops it. Those
#                      connections count toward a ceiling of WEBVPN_IP_FLOWS_PER_ADDRESS of their own, apart from the
#                      tunnel's own. up refuses a range that overlaps the node's local port range: keep it clear of
#                      every port something on the node uses. A tunnel's TCP or UDP packet from one of its own public
#                      ports leaves the node from that port, and from any other as below. The relay refuses a range that
#                      reaches 49152, where a client's stack takes the ports of its own connections, which up does not
#                      check: the relay drops a tunnel's packet from another tunnel's public port, so a connection from
#                      a private port in the range would time out.
#   WEBVPN_IP_PORTS_PER_TUNNEL
#                      the size of a block, as the relay is given it. Default: 8
#   WEBVPN_OWN_ADDRESSES
#                      the relay's own addresses, as the relay is given them, such as 203.0.113.7, 2001:db8::7, of
#                      which up takes the IPv4 ones: give every setup of the host the same list. With WEBVPN_IP_PORTS
#                      and an IPv4 address or more, up also lets a tunnel reach the public ports at those addresses,
#                      TCP and UDP: its own, and those of every tunnel of every setup of the host that has these rules.
#                      A TCP connection that a program of the host opens to one of them there, the relay's for a
#                      client among them, reaches it too. The relay decides which of a tunnel's packets to its own
#                      addresses it sends on, and the node turns them around: the tunnel reached sees the address
#                      dialed, with the sender's port when that is one of the sender's public ports, and otherwise a
#                      port of 61000 to 65535, or the port of the program's socket. A connection from a tunnel counts
#                      toward the sender's own ceiling, and every one toward the receiver's ceiling of connections to
#                      its public ports. The addresses must be outside the reserved destinations, which these rules
#                      check against the address a tunnel wrote. Nothing from a device opens a connection to the node
#                      itself: it takes from a device only TCP that answers a connection one of its programs opened to a
#                      public port, and maps no UDP of its programs. Once its table is loaded, the device joins the
#                      interface group 1597, the same for every setup of the host: a tunnel's connection that any table
#                      maps leaves only by a device of that group, so keep every other device out of it. Without public
#                      ports or an IPv4 address here, up loads none of these rules, and the device leaves the group.
#
# In every setup, a tunnel's TCP or UDP source port that is not one of its public ports leaves the node as a port of
# 61000 to 65535: the same one when it is in that span and no connection the node tracks holds it toward the same peer
# address and port, and another port of the span otherwise. The kernel keeps a free source port without looking at the
# node's sockets, so a tunnel that wrote first to a peer from a port a program of the node holds would take the packets
# that peer then sends to that port, and from another tunnel's public port, that tunnel's. The span lies above the
# node's local port range (net.ipv4.ip_local_port_range), where the node gives its own sockets their ports, and up
# refuses a local port range that reaches 61000. Keep programs that bind a fixed port, such as a VPN between hosts, out
# of the span as well. No public port lies there, since the relay refuses public ports from 49152 up. All the tunnels of
# the host hold at most 4536 connections open at once, or UDP flows tracked at once, toward one peer address, port and
# protocol, from ports that are not public ones.
#
# up loads one nftables table of its own, named after the device, which needs a kernel with connection tracking timeout
# policies (CONFIG_NF_CONNTRACK_TIMEOUT). The table's comment needs kernel 5.10 and nft 0.9.7 or later. It does not
# assume it is the only firewall on the host: another table that drops forwarded packets still drops the tunnels'
# packets, and has to let them through. Its address translation runs at the priorities -101, in prerouting and output,
# and 99, in postrouting, one ahead of other programs' at the usual dstnat and srcnat, so that another table's rules at
# those priorities do not override it; it translates only its own pool's connections and its own public ports. A table
# that runs earlier still translates first, and the forward rules then judge where its packets go. The table drops the
# packets from the device that connection tracking does not follow, which another table may make. An ICMP error a tunnel
# writes goes on as part of the connection it quotes, to where that connection's translation leads: the table lets none
# into a tunnel of its own, into a device of the interface group (see WEBVPN_OWN_ADDRESSES) or to a reserved address.

set -eu

device=${WEBVPN_IP_DEVICE:-webvpn0}
table=webvpn_$(printf %s "$device" | tr -c 'A-Za-z0-9_' '_')
# where a tunnel's source ports that are not its public ones go: above the node's local port range, where the node
# gives no socket a port, and no public port lies (see WEBVPN_IP_PORTS)
private_ports=61000-65535
# the interface group of the devices that tunnels reach each other through, fixed so that every setup of a host agrees
group=1597

fail() {
	echo "ip-tunnel-setup: $*" >&2
	exit 1
}

up() {
	pool=${WEBVPN_IP_POOL:?WEBVPN_IP_POOL is required, such as 198.18.0.0/28}
	user=${WEBVPN_IP_USER:?WEBVPN_IP_USER is required: the user the relay runs as}
	mtu=${WEBVPN_IP_MTU:-1500}
	flows=${WEBVPN_IP_FLOWS_PER_ADDRESS:-4096}
	case $flows in
	'' | *[!0-9]*) fail "WEBVPN_IP_FLOWS_PER_ADDRESS is not a number" ;;
	esac
	case $pool in
	*.*.*.*/*) ;;
	*) fail "WEBVPN_IP_POOL is not an IPv4 network written with its prefix length" ;;
	esac
	network=${pool%/*}
	prefix=${pool#*/}
	case $prefix in
	[89] | [12][0-9] | 30) ;;
	*) fail "WEBVPN_IP_POOL's prefix length is not 8 to 30" ;;
	esac
	last=${network##*.}
	address=${network%.*}.$((last + 1))
	# every address of the network but its own, the device's and the broadcast one
	addresses=$(((1 << (32 - prefix)) - 3))
	# through cat: dash reads a file a byte at a time, and a sysctl file gives a read past its start nothing
	local_ports=$(cat /proc/sys/net/ipv4/ip_local_port_range)
	low=${local_ports%%[!0-9]*}
	high=${local_ports##*[!0-9]}
	[ "$high" -lt "${private_ports%-*}" ] ||
		fail "the node's local port range, $low-$high, reaches ${private_ports%-*}, where tunnels' connections take \
their ports: end it at $((${private_ports%-*} - 1)) or lower"
	own_addresses
	public_ports
	reach_rules

	# without connection tracking timeout policies the kernel refuses the whole table, and nft would not say why. The
	# probe loads connection tracking too, whose size is read next.
	nft -f - <<EOF || fail "nft could not load a connection tracking timeout policy: run up as root, with nftables \
installed, on a kernel with CONFIG_NF_CONNTRACK_TIMEOUT"
table inet ${table}_probe { ct timeout probe { protocol tcp; l3proto ip; }; }
delete table inet ${table}_probe
EOF
	# The kernel keeps a tunnel's connections past the tunnel, so each address may hold its ceiling of open ones, and
	# each address that holds public ports that many again: that is what the tunnels can take of a table every program
	# on the node shares, and half of it stays for the others when this is the host's only setup.
	max=$(cat /proc/sys/net/netfilter/nf_conntrack_max)
	[ $(((addresses + holders) * flows)) -le $((max / 2)) ] ||
		fail "the pool's $addresses tunnel addresses, plus the $holders that hold public ports, times \
WEBVPN_IP_FLOWS_PER_ADDRESS, $flows, is more than half of the node's nf_conntrack_max, $max: take a smaller pool, \
a lower ceiling or no public ports, or raise nf_conntrack_max"

	ip link show dev "$device" >/dev/null 2>&1 || ip tuntap add dev "$device" mode tun user "$user"
	ip address replace "$address/$prefix" dev "$device"
	# an earlier up's other pool goes: the relay reads only the device's first IPv4 address
	ip -4 -o address show dev "$device" | while read -r _ _ _ held _; do
		[ "$held" = "$address/$prefix" ] || ip address delete "$held" dev "$device"
	done
	# Every tunnel's packets from the internet wait in the device's queue until the relay reads them. The kernel's
	# 500 lost the bursts servers send toward a busy tunnel: 124 to 1587 packets in each 16 s of downloads (measured
	# 2026-11-28), which the relay never sees to count. Full, the queue takes about 8.5 MB of kernel memory at 1500
	# bytes a packet, which no container's memory limit counts.
	ip link set dev "$device" mtu "$mtu" txqueuelen 4096 up
	# only when it is off: where it is on already, the step then needs no more than the right to change the network
	[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || echo 1 >/proc/sys/net/ipv4/ip_forward

	# The reserved destinations are the relay's own egress rule (crates/webvpn-server/src/egress.rs), held again here
	# so that a relay set to reach them still does not reach them through a tunnel.
	rules=$(cat <<EOF
	set reserved {
		type ipv4_addr
		flags interval
		elements = {
			0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24,
			192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24,
			224.0.0.0/4, 240.0.0.0/4
		}
	}

	# room for two elements a key: an element whose count fell to 0 takes room until the kernel frees it, and a full set
	# lets a new connection pass uncounted
	set flows {
		type ipv4_addr
		size $((2 * addresses))
		flags dynamic
	}

	counter flows_over_ceiling {
	}

	# established: as long as the relay keeps a quiet open TCP flow (TCP_OPEN_LIFE in crates/webvpn-server/src/flow.rs),
	# where the node's default is 5 days: a closed tunnel's connections count toward the ceilings of the next tunnel at
	# its address. The other states take nft's own values, not the node's. syn_sent, a connection whose SYN got no
	# answer yet, keeps 2 minutes from the SYN that made it: a SYN sent again does not start them over. The client's
	# stack (crates/webvpn-stack) resets an opening it gives up, and the reset takes the connection out at once, which
	# is what keeps unanswered openings from filling a ceiling. time_wait above all keeps nft's value, since the
	# masquerade picks a port only clear of the tracked connections, so a shorter one lets it reuse a 4-tuple that a
	# server still holds in TIME_WAIT. syn_recv, an answered SYN, and the states of a closing connection end at a packet
	# a live end sends within a round trip, or start over at each packet of a half closed one: a shorter time would cut
	# slow ends off and free little.
	ct timeout tunnel {
		protocol tcp
		l3proto ip
		policy = { established: 7440 }
	}

$public_map
	chain forward {
		type filter hook forward priority filter; policy accept;
$device_to_device
		# until tunnels have IPv6 addresses. The relay sends no IPv6 packet until then, so no test reaches this rule
		iifname "$device" meta nfproto ipv6 drop
		# a packet another table took out of connection tracking would pass every rule here that reads its connection,
		# and leave with its pool address: no translation applies to it, and no ceiling counts it
		iifname "$device" ct state untracked drop
		# an ICMP error goes on as part of the connection its quote names, to where that connection's translation sends
		# it, which the rules below do not read: none goes into a tunnel of a setup with the reach rules
		iifname "$device" ct state related oifgroup $group drop
$reserved_drop
		# only the packet that makes a connection: one sent again before an answer still has the state new, and right
		# after a refused attempt the address's count stands over its ceiling for a moment
		iifname "$device" ct state new ct status & confirmed == 0 add @flows { ip saddr ct count over $flows } \
			counter name flows_over_ceiling drop
		# the masquerade below translates no packet connection tracking calls invalid: it would leave with the pool's
		# address as its source
		iifname "$device" ct state invalid drop
		# A connection whose far side reset it stays tracked as closed for nft's 10 s, which no ceiling counts, and a SYN
		# on its four ports in that time passes on that entry as established: the connection it opens would count toward
		# neither ceiling. A SYN that meets an entry with 10 s or less left is dropped, in both directions. This rests on
		# nft's 10 s for a closed connection staying under its time for every other state, 30 s and more: a SYN sent
		# again on an answered opening after a lost answer meets its 60 s and passes.
		iifname "$device" ct state established ct expiration <= 10s tcp flags & (syn | ack) == syn drop
$public_count
		# the kernel takes a connection's timeout policy from its first packet only
		iifname "$device" ct timeout set "tunnel" accept
		oifname "$device" ct state established ct expiration <= 10s tcp flags & (syn | ack) == syn drop
		oifname "$device" ct state established,related accept
$public_forward
		oifname "$device" drop
	}

	chain input {
		type filter hook input priority filter; policy accept;
$reach_input
		iifname "$device" drop
	}

	# The address translation goes ahead of other programs' at the usual priorities, dstnat (-100) and srcnat (100): at
	# one priority the table made last decides, and the first chain that translates a connection decides for it. Its
	# rules match only this setup's pool and public ports, so going first takes nothing from the others. Numbers, since
	# nft 1.0.6 takes no priority name in the output hook.
$public_prerouting
$reach_output
	chain postrouting {
		type nat hook postrouting priority 99; policy accept;
$reach_postrouting
		# A tunnel's TCP or UDP source port that is not one of its public ports leaves as a port where no public port
		# lies and the node gives no socket a port. The kernel keeps a free source port, without looking at the node's
		# sockets, and picks any other for a connection that collides with another: anywhere else, a tunnel that wrote
		# first to a peer from a port a program of the node holds, or from another tunnel's public port, would take the
		# packets that peer sends to that port.
		ip saddr $pool oifname != "$device" meta l4proto { tcp, udp } $keep masquerade to :$private_ports
		ip saddr $pool oifname != "$device" masquerade
	}
EOF
	)
	# A table loaded again counts the ceilings from nothing, and the kernel takes the old one's timeout policy off every
	# connection that holds it, which then gets the node's timeout, 5 days by default, at its next packet: a table
	# that holds the same rules stays, and its comment says which they are.
	sum=$(printf %s "$rules" | cksum)
	if ! nft list table inet "$table" 2>/dev/null | grep -qF "comment \"$sum\""; then
		nft -f - <<EOF
table inet $table {}
delete table inet $table
table inet $table {
	comment "$sum"
$rules
}
EOF
	fi
	# only once its table holds the rules for it: the rules of every setup of the host take the packets of a device of
	# the group as a tunnel's
	ip link set dev "$device" group "$device_group"
}

# Sets public_map, public_count, public_forward, public_prerouting and keep to the rules of WEBVPN_IP_PORTS, empty
# when it is unset, and holders to the tunnel addresses that hold ports.
public_ports() {
	public_map= public_count= public_forward= public_prerouting= keep= holders=0
	range=${WEBVPN_IP_PORTS:-}
	[ -n "$range" ] || return 0
	size=${WEBVPN_IP_PORTS_PER_TUNNEL:-8}
	first=${range%-*}
	end=${range#*-}
	case $range:$size in
	[1-9]*-[1-9]*:[1-9]*) ;;
	*) fail "WEBVPN_IP_PORTS is not written first-last, or WEBVPN_IP_PORTS_PER_TUNNEL is not a number above 0" ;;
	esac
	case $first$end$size in
	*[!0-9]*) fail "WEBVPN_IP_PORTS is not written first-last, or WEBVPN_IP_PORTS_PER_TUNNEL is not a number above 0" ;;
	esac
	[ "$first" -le "$end" ] && [ "$end" -le 65535 ] || fail "WEBVPN_IP_PORTS is not a range of ports from 1 to 65535"
	[ "$size" -le $((end - first + 1)) ] || fail "WEBVPN_IP_PORTS_PER_TUNNEL is more than the ports of WEBVPN_IP_PORTS"
	# the relay refuses the same: it gives every address in turn, so one past the last block would get no port
	blocks=$(((end - first + 1) / size))
	[ "$blocks" -ge "$addresses" ] ||
		fail "WEBVPN_IP_POOL holds $addresses tunnel addresses and WEBVPN_IP_PORTS only $blocks blocks: make the \
pool smaller or the range larger, so that every address holds a block"
	[ "$end" -eq $((first + addresses * size - 1)) ] ||
		fail "WEBVPN_IP_PORTS runs past the block of the pool's last tunnel address, and no rule would map those \
ports: end it at $((first + addresses * size - 1))"
	# a datagram nobody asked for, to a socket the node bound there, would reach a tunnel
	[ "$first" -gt "$high" ] || [ "$end" -lt "$low" ] ||
		fail "WEBVPN_IP_PORTS overlaps the node's local port range, $low-$high: move it clear of that range"

	saved=$IFS
	IFS=.
	# shellcheck disable=SC2086
	set -- $network
	IFS=$saved
	base=$((($1 << 24) + ($2 << 16) + ($3 << 8) + $4))
	elements= held=
	k=0
	while [ "$k" -lt "$addresses" ]; do
		n=$((base + 2 + k))
		from=$((first + k * size))
		owner=$((n >> 24 & 255)).$((n >> 16 & 255)).$((n >> 8 & 255)).$((n & 255))
		elements="$elements $from-$((from + size - 1)) : $owner,"
		held="$held $owner . $from-$((from + size - 1)),"
		k=$((k + 1))
	done
	holders=$k

	public_map="	map public {
		type inet_service : ipv4_addr
		flags interval
		elements = {${elements%,} }
	}

	# each tunnel address with its own public ports
	set blocks {
		type ipv4_addr . inet_service
		flags interval
		elements = {${held%,} }
	}

	# as flows: twice the keys
	set inbound {
		type ipv4_addr
		size $((2 * holders))
		flags dynamic
	}

	counter inbound_over_ceiling {
	}
"
	# a count of their own: anyone can open these, and in the tunnel's count they would stop its own connections. Ahead
	# of the accept of the device's own packets, so that a connection from a tunnel of the device counts toward both.
	public_count="
		# a connection to a public port begins with a SYN, as the relay begins a tunnel's flow: any other segment would
		# hold a place of the address's ceiling for minutes, since nothing answers or resets it
		oifname \"$device\" ct status dnat ct state new tcp flags & (syn | ack) != syn drop
		oifname \"$device\" ct status dnat ct state new ct status & confirmed == 0 \\
			add @inbound { ip daddr ct count over $flows } counter name inbound_over_ceiling drop"
	public_forward="		oifname \"$device\" ct status dnat ct state new ct timeout set \"tunnel\" accept"
	public_prerouting="	chain prerouting {
		type nat hook prerouting priority -101; policy accept;
		iifname != \"$device\" fib daddr type local ip protocol { tcp, udp } dnat ip to th dport map @public
	}
"
	# a tunnel's own public ports leave as themselves
	keep="ip saddr . th sport != @blocks"
}

# Sets own to the IPv4 addresses of WEBVPN_OWN_ADDRESSES, the relay's own setting, as a list nft takes.
own_addresses() {
	own=
	for item in $(printf %s "${WEBVPN_OWN_ADDRESSES:-}" | tr ',' ' '); do
		case $item in
		*[!0-9.]*) ;;
		*.*.*.*) own="$own${own:+, }$item" ;;
		esac
	done
}

# Sets device_group, and the rules that let a tunnel, and a TCP connection of a program of the host, reach a public
# port at the own addresses, when up has public ports and an own IPv4 address. Without them, the rules keep every
# packet of the device from going back into a device, and check the reserved destinations after any translation.
reach_rules() {
	device_group=0
	device_to_device="		iifname \"$device\" oifname \"$device\" drop"
	reserved_drop="		iifname \"$device\" ip daddr @reserved drop"
	reach_input= reach_output= reach_postrouting=
	[ -n "$public_map" ] && [ -n "$own" ] || return 0
	device_group=$group
	device_to_device="
		# one tunnel reaches another only through a public port a map sent on, never at its own address. A bit test:
		# \"ct status != dnat\" compares the whole word, and so would drop every packet
		iifname \"$device\" oifname \"$device\" ct status & dnat == 0 drop"
	reserved_drop="
		# nor, from a tunnel of this setup, to a reserved address
		iifname \"$device\" ct state related ip daddr @reserved drop
		# the address the tunnel wrote: the destination of a connection it opens, before a map sent it on, or the peer
		# it answers. So a tunnel of a reserved pool is reached through a public port, and only so.
		iifname \"$device\" ct direction original ct original ip daddr @reserved drop
		iifname \"$device\" ct direction reply ct reply ip daddr @reserved drop
		# A tunnel's connection that any table mapped leaves only by a device of a setup of this host: another
		# program's map could send it to a reserved address behind another device, which the address it wrote hides.
		iifname \"$device\" ct direction original ct status dnat oifgroup != $group drop"
	public_prerouting="	chain prerouting {
		type nat hook prerouting priority -101; policy accept;
		iifgroup != $group fib daddr type local ip protocol { tcp, udp } dnat ip to th dport map @public
		# A tunnel, of this setup or of another with these rules, reaches a public port at the own addresses only. At
		# the host's other addresses, and at a port no block holds, its packet stays the host's, and the input chain
		# drops it.
		iifgroup $group ip daddr { $own } ip protocol { tcp, udp } dnat ip to th dport map @public
	}
"
	reach_input="
		# TCP that answers a connection a program of the host opened to a public port: a tunnel opens no connection
		# to the host, whatever the relay sends on. Never a SYN alone, which on the ports of such a connection that
		# closed would reach whatever program holds the host's port then.
		iifname \"$device\" ct direction reply ct status dnat tcp flags & (syn | ack) != syn accept"
	reach_output="
	# A TCP connection that a program of the host opens to a public port at an own address, the relay's for a client
	# among them, goes to the tunnel that holds the port. Only TCP: a tunnel's datagrams to the host would reach any
	# program that held the port then, so the input chain takes none.
	chain output_nat {
		type nat hook output priority -101; policy accept;
		ip daddr { $own } dnat ip to tcp dport map @public
	}

	# The receiver's ceiling, the rule on a SYN that meets a closed connection and the time of an open one, as in the
	# forward chain. By the address: in the output hook the interface is the route before the map.
	chain output {
		type filter hook output priority filter; policy accept;
		ip daddr $pool ct status dnat ct state new ct status & confirmed == 0 \\
			add @inbound { ip daddr ct count over $flows } counter name inbound_over_ceiling drop
		ip daddr $pool ct status dnat ct state established ct expiration <= 10s tcp flags & (syn | ack) == syn drop
		ip daddr $pool ct status dnat ct state new ct timeout set \"tunnel\"
	}
"
	reach_postrouting="
		# A tunnel's connection that a map sent back into a tunnel leaves from the address the tunnel dialed, from its
		# own public port or from a port where no public port lies, as toward the internet below.
		ip saddr $pool ct status dnat meta l4proto { tcp, udp } ip saddr . th sport != @blocks \\
			snat ip to ct original ip daddr : $private_ports
		ip saddr $pool ct status dnat snat ip to ct original ip daddr"
}

# Forwarding stays on: other things on the host may need it.
down() {
	if nft list table inet "$table" >/dev/null 2>&1; then
		nft delete table inet "$table"
	fi
	if ip link show dev "$device" >/dev/null 2>&1; then
		ip link delete dev "$device"
	fi
}

case ${1:-} in
up) up ;;
down) down ;;
*) fail "usage: $0 up|down" ;;
esac
