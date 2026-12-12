#!/bin/sh
# Usage: scripts/qemu-smoke.sh DIST — on a Linux amd64 or arm64 host with qemu-user and python3.
# Runs the node checks of every Linux archive from scripts/release against a node on 127.0.0.1,
# the other architectures under QEMU user-mode emulation; fails when a check does not measure.
set -eu
dist=$(cd "$1" && pwd)
command -v python3 >/dev/null || { echo "python3 is needed to read the results" >&2; exit 2; }
case $(uname -m) in
x86_64) host=amd64 ;;
aarch64) host=arm64 ;;
*) echo "unsupported host $(uname -m)" >&2; exit 2 ;;
esac

work=$(mktemp -d)
node=
trap '[ -z "$node" ] || kill "$node" 2>/dev/null; rm -rf "$work"' EXIT
for f in "$dist"/connverifier_*_linux_*.tar.gz; do
	name=${f##*_linux_}
	name=${name%.tar.gz}
	mkdir "$work/$name"
	tar -xzf "$f" -C "$work/$name" connverifier
done

mkdir -m 700 "$work/state"
"$work/$host/connverifier" serve -state-dir "$work/state" -listen 127.0.0.1:17443 >"$work/node.log" 2>&1 &
node=$!
tries=0
until grep -q "node listening" "$work/node.log"; do
	tries=$((tries + 1))
	[ "$tries" -le 50 ] || { cat "$work/node.log" >&2; exit 1; }
	sleep 0.2
done
"$work/$host/connverifier" invite create -state-dir "$work/state" -label smoke -addr 127.0.0.1:17443 >"$work/invite" 2>/dev/null

qemu() {
	for q in "qemu-$1-static" "qemu-$1"; do
		command -v "$q" && return
	done
	echo "qemu-$1 is not installed" >&2
	exit 2
}

checks=udp-baseline,tcp-baseline,pmtu,nat,tcp-load,quic-load,udp-load
failed=0
run() { # name, then an emulator command line or nothing
	name=$1
	shift
	echo "== $name $*"
	"$@" "$work/$name/connverifier" check -node @"$work/invite" -yes -family 4 -only "$checks" \
		-duration 5s -load-time 4s -no-save -format json >"$work/$name.json" 2>"$work/$name.err" || true
	# Every named check must have measured, and each load both ways: ERROR, UNSUPPORTED or SKIP,
	# or a load that broke in one direction (a WARN), means something does not work here.
	if ! python3 - "$work/$name.json" "$checks" <<'EOF'
import json, sys
run = json.load(open(sys.argv[1]))
want = set(sys.argv[2].split(","))
loads = {"tcp-load": "goodput", "quic-load": "goodput", "udp-load": "capacity"}
bad = set(want)
for c in run["checks"]:
    if c["id"] not in want:
        continue
    values = {m["id"] for m in c["metrics"] if m.get("value") is not None}
    noun = loads.get(c["id"])
    missing = [d for d in ("download", "upload") if noun and f"{d}.{noun}" not in values]
    print(f"  {c['id']} {c['status']}" + "".join(f", no {d} {noun}" for d in missing))
    if c["status"] in ("PASS", "WARN", "FAIL", "INVALID") and not missing:
        bad.discard(c["id"])
sys.exit(1 if bad else 0)
EOF
	then
		tail -20 "$work/$name.err" >&2
		failed=1
	fi
}

# No FPU on the emulated MIPS and ARMv5 CPUs: hard-float code would stop on an illegal
# instruction. QEMU copies send-side UDP_SEGMENT data unconverted to a big-endian guest,
# so quic-go's segmentation offload is off on mips.
if [ "$host" = amd64 ]; then other=$(qemu aarch64); else other=$(qemu x86_64); fi
arm=$(qemu arm)
mips=$(qemu mips)
mipsel=$(qemu mipsel)
if [ "$host" = amd64 ]; then run amd64; else run amd64 "$other"; fi
if [ "$host" = arm64 ]; then run arm64; else run arm64 "$other"; fi
run armv7 "$arm" -cpu cortex-a7
run armv5 "$arm" -cpu arm926
run mips env QUIC_GO_DISABLE_GSO=true "$mips" -cpu 24Kc
run mipsle "$mipsel" -cpu 24Kc
exit "$failed"
