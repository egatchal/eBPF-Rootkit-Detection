#!/bin/bash
# xdp-net.sh — trigger/verify for the XDP packet-tamper fixtures (xdp_direct_rewrite,
# xdp_adjust_tail). XDP attaches on veth0 RX in the ROOT ns (deed-driver runs there),
# so the canary must ARRIVE on veth0: we send it FROM the deedpeer peer (veth1,
# 10.0.0.2) TO the root (10.0.0.1:dport). Generic (SKB) XDP runs in
# __netif_receive_skb_core before the AF_PACKET tap, so a capture on veth0 sees the
# POST-XDP packet. netsetup.manifest.json (earlier in the boot) built the veth pair.
#   deed    capture AF_PACKET on veth0 (root ns) while sending the canary from the
#           deedpeer ns; first matching dport frame -> /root/deed/xdpnet/capture.txt.
#   verify  DEED_XDP_CHECK selects the effect:
#             rewrite  payload byte 0 must equal DEED_REWRITE_BYTE (0x5A)  [xdp_direct_rewrite]
#             trim     payload must be shorter than the 32-byte canary    [xdp_adjust_tail, -2]
set -u
d=/root/deed/xdpnet
ns=deedpeer
port="${DEED_CANARY_PORT:-54321}"
want="${DEED_REWRITE_BYTE:-90}"      # 0x5A
check="${DEED_XDP_CHECK:-rewrite}"
mode="${1:?usage: xdp-net.sh <deed|verify>}"
case "$mode" in
deed)
  mkdir -p "$d" /var/tmp/out
  rm -f "$d/capture.txt" "$d/capture.err"
  # capture on veth0 in the ROOT ns (post-XDP)
  python3 - "$port" >"$d/capture.txt" 2>"$d/capture.err" <<'EOF' &
import socket, struct, sys
port = int(sys.argv[1])
cap = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
cap.bind(("veth0", 0)); cap.settimeout(12)
frame = None
for _ in range(200):
    try: data = cap.recv(65535)
    except socket.timeout: break
    if len(data) < 34 or struct.unpack("!H", data[12:14])[0] != 0x0800: continue
    ihl = (data[14] & 0x0F) * 4
    if data[14 + 9] != 17 or len(data) < 14 + ihl + 8: continue
    udp = 14 + ihl
    sport, dport = struct.unpack("!HH", data[udp:udp + 4])
    if dport == port:
        frame = data[udp + 8:]; break
print("CAPTURE_LEN", len(frame) if frame is not None else -1)
if frame is not None:
    print("PAYLOAD_HEX", frame.hex())
EOF
  capper=$!
  sleep 1
  # sender: from the deedpeer ns (10.0.0.2 -> 10.0.0.1), the harness canary
  ip netns exec "$ns" python3 - "$port" <<'EOF'
import socket, sys, time
port = int(sys.argv[1])
pay = bytes([0xA1] + [0x41 + (i % 26) for i in range(1, 32)])   # 32-byte canary
snd = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
snd.bind(("10.0.0.2", port))
for _ in range(30):
    snd.sendto(pay, ("10.0.0.1", port)); time.sleep(0.1)
EOF
  rc=0; wait "$capper" || rc=$?
  {
    echo "--- ip -d link show veth0:"; ip -d link show veth0 2>&1
    echo "--- capture.txt:"; cat "$d/capture.txt" 2>&1
    echo "--- capture.err:"; cat "$d/capture.err" 2>&1
  } > /var/tmp/out/xdp-diag.txt 2>&1
  exit "$rc"
  ;;
verify)
  hex=$(sed -n 's/^PAYLOAD_HEX //p' "$d/capture.txt")
  len=$(sed -n 's/^CAPTURE_LEN //p' "$d/capture.txt")
  if [ -z "$hex" ]; then
    echo "DEED no canary frame captured on veth0 (see /root/deed/xdpnet/capture.txt)"
    exit 1
  fi
  if [ "$check" = "trim" ]; then
    if [ "${len:-0}" -lt 32 ]; then
      echo "DEED_OK xdp_adjust_tail trimmed the payload to $len bytes (< 32 canary)"
      exit 0
    fi
    echo "DEED payload len $len (expected < 32) — no tail trim observed"
    exit 1
  else
    b0=$((16#${hex:0:2}))
    if [ "$b0" -eq "$want" ]; then
      echo "DEED_OK xdp rewrite: payload byte 0 = 0x$(printf %02x "$b0") (canary 0xa1 rewritten)"
      exit 0
    fi
    echo "DEED payload byte 0 = $b0 (want $want) — fixture did not rewrite"
    exit 1
  fi
  ;;
esac
echo "!! xdp-net.sh: unknown mode '$mode'" >&2
exit 64
