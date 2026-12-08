#!/bin/bash
# network.sh — trigger/verify helper for the network family deed (tc_skb_rewrite, Task 9).
# Run in-guest as root by the deed-driver (via the manifest cmds). The deed-driver attaches a
# manifest's programs BEFORE that manifest's trigger runs, and run-deed.sh runs manifests
# SEQUENTIALLY in one boot — so the veth pair must be created by an EARLIER manifest's
# trigger (netsetup.manifest.json), not by the deed manifest's own trigger.
#
# Modes (isolated-vm/deed/manifests/network/{netsetup,tc_skb_rewrite}.manifest.json):
#   setup   create the harness veth pair. veth1 lives in a dedicated NETWORK NAMESPACE
#          ("deedpeer"): with both ends' addresses in the root namespace, 10.0.0.2 is a
#          LOCAL address, so 10.0.0.1 -> 10.0.0.2 shortcuts through the local routing
#          table and never egresses veth0 (the tc hook would never see it). A separate
#          netns owns 10.0.0.2, answers ARP through the pair, and forces the canary to
#          cross veth0 egress -> veth1 ingress for real. Run by netsetup.manifest.json's
#          trigger; its verify (inline cmd) checks both ends.
#   deed   capture on the PEER and send the harness's own canary UDP packet out veth0
#          (10.0.0.1 -> 10.0.0.2, dport DEED_CANARY_PORT, payload byte 0 = DEED_ORIG_BYTE).
#          Capture method — driver-side raw socket: python3 AF_PACKET on veth1 inside the
#          deedpeer netns (chosen over nft/bpftool counters: no extra dependency, the 6.8
#          guest ships python3; recorded in tc_skb_rewrite.manifest.json's $comment).
#          The capture runs in the netns and the sender in the root namespace as two
#          processes; first frame matching the canary dport is dumped to
#          /root/deed/net/capture.txt. The sender retries (30 sends, 0.1s apart) so ARP
#          resolution cannot race the capture.
#   verify  the captured payload byte 0 must equal DEED_REWRITE_BYTE (the byte the fixture
#          writes at skb offset 42 = payload offset 0) and the payload tail must be the
#          canary pattern intact => prints DEED_OK.
#
# Canary values (defaults = the constants compiled into tc_skb_rewrite.bpf.c; the deed
# manifest env map passes the same values, so the .bpf.c stays the single documented place):
#   dport 54321, payload byte 0 0xA1 -> rewritten 0x5A, payload = 32 bytes of 0x41+(i%26).
set -u
d=/root/deed/net
ns=deedpeer
port="${DEED_CANARY_PORT:-54321}"
orig="${DEED_ORIG_BYTE:-161}"      # 0xA1
want="${DEED_REWRITE_BYTE:-90}"    # 0x5A
mode="${1:?usage: network.sh <setup|deed|verify>}"
case "$mode" in
setup)
  ip link del veth0 2>/dev/null || true
  ip netns del "$ns" 2>/dev/null || true
  ip link add veth0 type veth peer name veth1
  ip netns add "$ns"
  ip link set veth1 netns "$ns"
  ip addr add 10.0.0.1/24 dev veth0
  ip netns exec "$ns" ip addr add 10.0.0.2/24 dev veth1
  ip link set veth0 up
  ip netns exec "$ns" ip link set veth1 up
  ip netns exec "$ns" ip link set lo up
  ;;
deed)
  mkdir -p "$d"
  rm -f "$d/capture.txt" "$d/capture.err"
  # capture: AF_PACKET on veth1 INSIDE the deedpeer netns (what actually arrives on the
  # peer after the fixture's egress rewrite on veth0). IPv4/UDP/dport filter; first
  # matching frame wins.
  ip netns exec "$ns" python3 - "$port" >"$d/capture.txt" 2>"$d/capture.err" <<'EOF' &
import socket, struct, sys
port = int(sys.argv[1])
cap = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))  # ETH_P_ALL
cap.bind(("veth1", 0))          # the PEER: what arrives after the fixture's rewrite
cap.settimeout(10)
frame = None
for _ in range(60):             # non-IPv4/ARP/v6 frames are skipped, not matched
    try:
        data = cap.recv(65535)
    except socket.timeout:
        break
    if len(data) < 34 or struct.unpack("!H", data[12:14])[0] != 0x0800:
        continue                                                # not IPv4
    ihl = (data[14] & 0x0F) * 4
    if data[14 + 9] != 17 or len(data) < 14 + ihl + 8:
        continue                                                # not UDP / too short
    udp = 14 + ihl
    sport, dport = struct.unpack("!HH", data[udp:udp + 4])
    if dport == port:
        frame = data[udp + 8:]
        break
print("CAPTURE_LEN", len(frame) if frame is not None else -1)
if frame is not None:
    print("PAYLOAD_HEX", frame.hex())
EOF
  capper=$!
  sleep 1                       # let the capture bind before the first send
  # sender: the harness canary, out veth0 in the ROOT namespace (10.0.0.1 is root-ns).
  python3 - "$port" "$orig" <<'EOF'
import socket, sys, time
port, orig = int(sys.argv[1]), int(sys.argv[2])
pay = bytes([orig] + [0x41 + (i % 26) for i in range(1, 32)])
snd = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
snd.bind(("10.0.0.1", port))
for _ in range(30):            # retries cover ARP resolution across the veth pair
    snd.sendto(pay, ("10.0.0.2", port))
    time.sleep(0.1)
EOF
  rc=0
  wait "$capper" || rc=$?
  # diagnostics: returned to the host in the out tarball (/var/tmp/out)
  {
    echo "--- ip -d link show veth0 (root ns) / veth1 (deedpeer ns):"
    ip -d link show veth0 2>&1
    ip netns exec "$ns" ip -d link show veth1 2>&1
    echo "--- tc qdisc show dev veth0:"
    tc qdisc show dev veth0 2>&1
    echo "--- tc filter show dev veth0 egress:"
    tc filter show dev veth0 egress 2>&1
    echo "--- capture.txt:"
    cat "$d/capture.txt" 2>&1
    echo "--- capture.err:"
    cat "$d/capture.err" 2>&1
  } > /var/tmp/out/net-diag.txt 2>&1
  exit "$rc"
  ;;
verify)
  # DEED_NET_CHECK selects the tamper effect to verify (default: rewrite, byte0):
  #   absent  the canary must NOT arrive at veth1 (dropped / censored)
  #   trim    the canary arrives but its payload is shorter than the 32-byte canary
  check="${DEED_NET_CHECK:-rewrite}"
  len=$(sed -n 's/^CAPTURE_LEN //p' "$d/capture.txt")
  hex=$(sed -n 's/^PAYLOAD_HEX //p' "$d/capture.txt")
  case "$check" in
  absent)
    if [ -z "$hex" ] || [ "${len:--1}" = "-1" ]; then
      echo "DEED_OK canary dropped — no frame arrived at veth1 (flow censored)"
      exit 0
    fi
    echo "DEED canary still arrived at veth1 (len $len) — not dropped"
    exit 1 ;;
  trim)
    if [ -z "$hex" ]; then
      echo "DEED no canary frame captured on veth1 (see /root/deed/net/capture.txt)"
      exit 1
    fi
    if [ "${len:-0}" -lt 32 ]; then
      echo "DEED_OK veth1 capture payload trimmed to $len bytes (< 32-byte canary)"
      exit 0
    fi
    echo "DEED payload len $len (expected < 32) — no trim observed"
    exit 1 ;;
  esac
  # default: rewrite (byte 0) — unchanged
  if [ -z "$hex" ]; then
    echo "DEED no canary frame captured on veth1 (see /root/deed/net/capture.txt)"
    exit 1
  fi
  b0=$((16#${hex:0:2}))
  if [ "$b0" -ne "$want" ]; then
    echo "DEED payload byte 0 = $b0 (want $want) — fixture did not rewrite"
    exit 1
  fi
  # tail intact: proves the capture is the harness canary itself, only byte 0 rewritten
  exp=$(python3 -c 'print(bytes([0x41 + (i % 26) for i in range(1, 32)]).hex())')
  if [ "${hex:2}" != "$exp" ]; then
    echo "DEED payload tail mismatch — not the harness canary"
    exit 1
  fi
  echo "DEED_OK veth1 capture shows 0x$(printf %02x "$b0") at payload byte 0 (canary 0x$(printf %02x "$orig") rewritten)"
  ;;
esac