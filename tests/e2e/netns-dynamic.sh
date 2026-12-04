#!/bin/sh
set -eu

velvetd=${1:?usage: netns-dynamic.sh /path/to/velvetd /path/to/babel-rs /path/to/velvetctl}
babel_rs=${2:?usage: netns-dynamic.sh /path/to/velvetd /path/to/babel-rs /path/to/velvetctl}
velvetctl=${3:?usage: netns-dynamic.sh /path/to/velvetd /path/to/babel-rs /path/to/velvetctl}
test -x "${velvetd}" || { echo "velvetd is not executable: ${velvetd}" >&2; exit 2; }
test -x "${babel_rs}" || { echo "babel-rs is not executable: ${babel_rs}" >&2; exit 2; }
test -x "${velvetctl}" || { echo "velvetctl is not executable: ${velvetctl}" >&2; exit 2; }
test "$(id -u)" -eq 0 || { echo "netns E2E must run as root" >&2; exit 2; }
for command in ip wg ping python3 grep mktemp kill awk; do command -v "${command}" >/dev/null || { echo "missing command: ${command}" >&2; exit 2; }; done

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "${script_dir}/core-topology.sh"
generator="${script_dir}/generate-dynamic-core.py"
suffix=$$
bridge="vdbr${suffix}"
runtime=$(mktemp -d /tmp/velvet-dynamic.XXXXXXXX)
nodes="ea eb r1 r2 r3 xa xb xc"
pids=

namespace() { printf 'vd-%s-%s' "$1" "${suffix}"; }
uuid() {
  case $1 in
    ea) index=1;; eb) index=2;; r1) index=3;; r2) index=4;;
    r3) index=5;; xa) index=6;; xb) index=7;; xc) index=8;;
  esac
  printf '20000000-0000-4000-8000-%012d' "${index}"
}
loopback_index() {
  case $1 in
    ea) echo 1;; eb) echo 2;; r1) echo 3;; r2) echo 4;;
    r3) echo 5;; xa) echo 6;; xb) echo 7;; xc) echo 8;;
  esac
}
diagnose() {
  for node in ${nodes}; do
    ns=$(namespace "${node}")
    echo "--- ${node}: status and Dynamic Link events ---" >&2
    test ! -f "${runtime}/${node}.dynamic-status" || cat "${runtime}/${node}.dynamic-status" >&2
    test ! -f "${runtime}/${node}.log" || grep -E 'velvet-dynamic|panic|no such device|counterproposal' "${runtime}/${node}.log" | tail -n 100 >&2 || true
    test ! -f "${runtime}/${node}.log" || tail -n 25 "${runtime}/${node}.log" >&2
    ip -n "${ns}" -6 route show table 20000 >&2 2>/dev/null || true
    ip netns exec "${ns}" wg show >&2 2>/dev/null || true
  done
}
cleanup() {
  status=$?
  test "${status}" -eq 0 || diagnose
  for pid in ${pids}; do kill -TERM "${pid}" 2>/dev/null || true; done
  sleep 1
  for node in ${nodes}; do
    for child in $(ip netns pids "$(namespace "${node}")" 2>/dev/null); do kill -TERM "${child}" 2>/dev/null || true; done
    ip netns del "$(namespace "${node}")" 2>/dev/null || true
    rm -rf -- "/run/velvet/$(uuid "${node}")" "/run/velvet-babel/$(uuid "${node}")" "/var/lib/velvet/$(uuid "${node}")"
  done
  ip link del "${bridge}" 2>/dev/null || true
  rm -rf -- "${runtime}"
}
trap cleanup EXIT INT TERM

umask 077
create_core_keys
python3 "${generator}" "${runtime}" "${babel_rs}"

# This milestone must contain no operator-configured static multi-hop routes.
if grep -q '"routes"' "${runtime}"/*.json; then
  echo "dynamic NodeSpec unexpectedly contains static routes" >&2
  exit 1
fi

create_core_underlay vd

add_attached ea access0 10.100.30.1/24 fd30:100:30::1/64
add_attached eb access0 10.100.31.1/24 10.100.32.1/24 fd30:100:32::1/64
add_attached xa service0 10.60.1.1/24 10.61.1.1/24 10.100.201.1/24 fd30:60:1::1/64
add_attached xb service0 10.60.2.1/24 10.100.202.1/24
add_attached xc service0 10.60.3.1/24

# Model existing host default traffic outside all Velvet selectors. The leaf
# xc advertises ordinary split defaults; learning them must not capture this traffic.
ip -n "$(namespace ea)" address add 2001:db8:ffff::1/64 dev underlay0 nodad
ip -n "$(namespace r1)" address add 2001:db8:ffff::2/64 dev underlay0 nodad
ip -n "$(namespace r1)" address add 198.51.100.9/32 dev lo
ip -n "$(namespace r1)" address add 2001:db8:ffff:1::9/128 dev lo nodad
ip -n "$(namespace ea)" route add default via 192.0.2.21 dev underlay0
ip -n "$(namespace ea)" -6 route add default via 2001:db8:ffff::2 dev underlay0
check_host_routing() {
  ip -n "$(namespace ea)" route get 198.51.100.9 from 192.0.2.11 | grep -q 'via 192.0.2.21 dev underlay0'
  ip -n "$(namespace ea)" -6 route get 2001:db8:ffff:1::9 from 2001:db8:ffff::1 | grep -q 'via 2001:db8:ffff::2 dev underlay0'
  ip netns exec "$(namespace ea)" ping -c 1 -W 3 -I 192.0.2.11 198.51.100.9 >/dev/null
  ip netns exec "$(namespace ea)" ping -6 -c 1 -W 3 -I 2001:db8:ffff::1 2001:db8:ffff:1::9 >/dev/null
}
check_host_routing

for node in ${nodes}; do
  ns=$(namespace "${node}")
  ip netns exec "${ns}" "${velvetd}" --config "${runtime}/${node}.json" --reconcile-interval 5s >"${runtime}/${node}.log" 2>&1 &
  pid=$!
  printf '%s\n' "${pid}" >"${runtime}/${node}.pid"
  pids="${pids} ${pid}"
done

wait_babel() {
  node=$1; attempt=0
  while :; do
    grep -q '"event":"babel-rs","status":"running"' "${runtime}/${node}.log" 2>/dev/null && return
    attempt=$((attempt + 1))
    test "${attempt}" -lt 30 || { echo "${node}: managed babel-rs did not start" >&2; exit 1; }
    sleep 1
  done
}
for node in ${nodes}; do wait_babel "${node}"; done

attempt=0
while :; do
  # Babel's ready log precedes velvetd's control socket. A connection miss
  # belongs inside the existing bounded readiness loop, not shell set -e.
  if ip netns exec "$(namespace ea)" "${velvetctl}" status --config "${runtime}/ea.json" >"${runtime}/ea.status" 2>"${runtime}/ea.status-error" &&
     grep -q '"ready":true' "${runtime}/ea.status"; then break; fi
  attempt=$((attempt + 1)); test "${attempt}" -lt 30 || { echo "velvetd did not become ready" >&2; exit 1; }; sleep 1
done
grep -q '"state":"running"' "${runtime}/ea.status"

# Exactly one velvetd owns a network namespace.
if ip netns exec "$(namespace ea)" "${velvetd}" --config "${runtime}/ea.json" --once >"${runtime}/second.log" 2>&1; then
  echo "a second velvetd unexpectedly acquired the namespace" >&2
  exit 1
fi
grep -q 'another velvetd already owns this network namespace' "${runtime}/second.log"

wait_ping6() {
  node=$1; target=$2; ns=$(namespace "${node}"); attempt=0
  while ! ip netns exec "${ns}" ping -6 -c 1 -W 1 -I "fd78:abcd::$(loopback_index "${node}")" "${target}" >/dev/null 2>&1; do
    attempt=$((attempt + 1))
    test "${attempt}" -lt 60 || { echo "${node}: loopback ${target} did not converge" >&2; exit 1; }
    sleep 1
  done
}

# Every generated node loopback must become reachable across the dynamic RIB.
for source in ${nodes}; do
  for index in 1 2 3 4 5 6 7 8; do
    [ "${index}" = "$(loopback_index "${source}")" ] && continue
    wait_ping6 "${source}" "fd78:abcd::${index}"
  done
done

for node in ${nodes}; do
  ip -n "$(namespace "${node}")" -o -6 addr show dev vv-loop scope global | grep -q 'fd78:abcd::'
done

# Invalid NodeSpec reload is rejected without disturbing the active generation;
# reloading an equivalent effective config preserves the same generation.
cp "${runtime}/ea.json" "${runtime}/ea.valid.json"
printf '{ invalid json\n' >"${runtime}/ea.json"
if ip netns exec "$(namespace ea)" "${velvetctl}" reload --config "${runtime}/ea.valid.json" >"${runtime}/invalid-reload.log" 2>&1; then
  echo "invalid NodeSpec reload unexpectedly succeeded" >&2
  exit 1
fi
grep -q 'reload_rejected' "${runtime}/invalid-reload.log"
cp "${runtime}/ea.valid.json" "${runtime}/ea.json.new"
mv "${runtime}/ea.json.new" "${runtime}/ea.json"
ip netns exec "$(namespace ea)" "${velvetctl}" reload --config "${runtime}/ea.json" >"${runtime}/valid-reload.log"
ip netns exec "$(namespace ea)" "${velvetctl}" status --config "${runtime}/ea.json" | grep -q '"config_generation":1'
wait_ping6 ea fd78:abcd::8

# Killing only the managed child must produce a non-zero exit, supervisor
# backoff, a new ready child, and restored routes without restarting velvetd.
parent_ea=$(cat "${runtime}/ea.pid")
child_ea=
for candidate in $(ip netns pids "$(namespace ea)"); do
  if test "$(cat "/proc/${candidate}/comm")" = babel-rs; then child_ea=${candidate}; break; fi
done
test -n "${child_ea}" || { echo "ea babel-rs child was not found" >&2; exit 1; }
kill -KILL "${child_ea}"
attempt=0
running_count=$(grep -c '"event":"babel-rs","status":"running"' "${runtime}/ea.log" || true)
while test "${running_count}" -lt 2; do
  attempt=$((attempt + 1)); test "${attempt}" -lt 45 || { echo "babel-rs child was not restarted" >&2; exit 1; }; sleep 1
  running_count=$(grep -c '"event":"babel-rs","status":"running"' "${runtime}/ea.log" || true)
done
kill -0 "${parent_ea}"
# A ready child is not yet a converged routing dependency. A random restart
# sequence can remain behind surviving feasibility history for about 180s.
# Match the pinned Babel restart suite's 240s bound before starting Fabric's
# unchanged forwarding checks. Require current sequences in both directions;
# an early ping can succeed using stale pre-crash kernel routes.
python3 - "/run/velvet-babel/$(uuid ea)/babel-rs.ctl" "/run/velvet-babel/$(uuid xc)/babel-rs.ctl" "${runtime}/babel-crash-recovery.status" <<'PY'
import json
from pathlib import Path
import socket
import sys
import time

started = time.monotonic()
deadline = started + 240
last = {}

def request(path, command, **params):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Babel convergence deadline")
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(min(2, remaining))
        sock.connect(path)
        with sock.makefile("rwb") as stream:
            json.loads(stream.readline())
            stream.write((json.dumps({"api_version": 1, "id": 1,
                "command": command, "params": params}) + "\n").encode())
            stream.flush()
            response = json.loads(stream.readline())
            if not response.get("ok"):
                raise RuntimeError(response)
            return response["result"]

def selected(routes, sequence):
    return any(r.get("selected") and r.get("source") is None
               and r.get("sequence_number") == sequence for r in routes["routes"])

while time.monotonic() < deadline:
    try:
        ea = request(sys.argv[1], "status")
        xc = request(sys.argv[2], "status")
        to_ea = request(sys.argv[2], "routes", destination="fd78:abcd::1/128")
        to_xc = request(sys.argv[1], "routes", destination="fd78:abcd::8/128")
        last = {"ea": ea, "xc": xc, "to_ea": to_ea, "to_xc": to_xc}
        if (all(s.get("ready") and not s["export"]["last_error"] for s in (ea, xc))
                and selected(to_ea, ea["sequence_number"])
                and selected(to_xc, xc["sequence_number"])):
            last["convergence_seconds"] = round(time.monotonic() - started, 3)
            Path(sys.argv[3]).write_text(json.dumps(last, indent=2))
            print(f"Babel crash routing prerequisite: PASS ({last['convergence_seconds']}s)", flush=True)
            break
    except (OSError, ValueError, RuntimeError) as error:
        last = {"error": str(error)}
    time.sleep(min(1, max(0, deadline - time.monotonic())))
else:
    Path(sys.argv[3]).write_text(json.dumps(last, indent=2))
    raise SystemExit("Babel routing prerequisite failed to converge within 240s: " + json.dumps(last))
PY
kill -0 "${parent_ea}"
wait_ping6 ea fd78:abcd::8
wait_ping6 xc fd78:abcd::1

wait_ping4() {
  node=$1; source=$2; target=$3; ns=$(namespace "${node}"); attempt=0
  while ! ip netns exec "${ns}" ping -c 1 -W 1 -I "${source}" "${target}" >/dev/null 2>&1; do
    attempt=$((attempt + 1))
    test "${attempt}" -lt 45 || { echo "${node}: ${source} -> ${target} did not converge" >&2; exit 1; }
    sleep 1
  done
}
wait_ping4 ea 10.100.30.1 10.60.1.1
wait_ping4 ea 10.100.30.1 10.60.2.1
wait_ping4 eb 10.100.32.1 10.100.201.1
wait_ping4 eb 10.100.31.1 10.60.3.1
wait_ping4 eb 10.100.31.1 10.61.1.1
for item in 'ea:30' 'eb:32'; do
  node=${item%:*}; pool=${item#*:}; attempt=0
  until ip netns exec "$(namespace "${node}")" ping -6 -c 1 -W 1 -I "fd30:100:${pool}::1" fd30:60:1::1 >/dev/null 2>&1; do
    attempt=$((attempt + 1)); test "${attempt}" -lt 45 || exit 1
    sleep 1
  done
done

# Representative routes must be Babel-owned and genuinely multi-hop.
ip -n "$(namespace ea)" -6 route show table 20000 exact fd78:abcd::8/128 proto 203 | grep -q fd78:abcd::8
ip -n "$(namespace ea)" route show table 20030 exact 10.60.2.0/24 proto 203 | grep -q 10.60.2.0/24
ip -n "$(namespace eb)" route show table 20031 exact 10.61.1.0/24 proto 203 | grep -q 10.61.1.0/24
ip -n "$(namespace eb)" -details rule show | grep -q 'from 10.100.32.0/24 lookup 20030 proto 201'
ip -n "$(namespace xa)" -details rule show | grep -q 'to 10.100.32.0/24 lookup 20000 proto 201'
ip -n "$(namespace xa)" -6 -details rule show | grep -q 'to fd30:100:32::/64 lookup 20000 proto 201'
ip -n "$(namespace xa)" route show table 20000 exact 10.100.32.0/24 proto 203 | grep -q 10.100.32.0/24
ip -n "$(namespace xa)" -6 route show table 20000 exact fd30:100:32::/64 proto 203 | grep -q fd30:100:32::/64

wait_route8() {
  presence=$1; attempt=0
  while :; do
    route=$(ip -n "$(namespace ea)" -6 route show table 20000 exact fd78:abcd::8/128 proto 203 2>/dev/null || true)
    default4=$(ip -n "$(namespace ea)" route show table 20000 exact 128.0.0.0/1 proto 203 2>/dev/null || true)
    default6=$(ip -n "$(namespace ea)" -6 route show table 20000 exact ::/1 proto 203 2>/dev/null || true)
    if { test "${presence}" = present && test -n "${route}" && test -z "${default4}${default6}"; } ||
       { test "${presence}" = absent && test -z "${route}${default4}${default6}"; }; then return; fi
    attempt=$((attempt + 1))
    # A graceful retraction normally converges immediately.  The upper bound
    # also covers expiry after a lost UDP retraction (3.5 x the 16s Update
    # interval), which is part of Babel's normal recovery path.
    test "${attempt}" -lt 70 || { echo "xc route did not become ${presence}" >&2; exit 1; }
    sleep 1
  done
}

# Stopping both leaf daemons withdraws its origins; restarting the same
# velvetd/babel-rs pair must restore Router-ID state and reconverge.
wait_route8 present
check_host_routing
pid_xc=$(cat "${runtime}/xc.pid")
kill -TERM "${pid_xc}"
wait "${pid_xc}" || true
for child in $(ip netns pids "$(namespace xc)"); do kill -TERM "${child}"; done
wait_route8 absent
check_host_routing
ip netns exec "$(namespace xc)" "${velvetd}" --config "${runtime}/xc.json" --reconcile-interval 5s >>"${runtime}/xc.log" 2>&1 &
pid_xc=$!
printf '%s\n' "${pid_xc}" >"${runtime}/xc.pid"
pids="${pids} ${pid_xc}"
wait_route8 present
wait_ping6 ea fd78:abcd::8
check_host_routing

# Restart the same sparse Core with Dynamic Link enabled. No static multi-hop
# route is added: routed VFP discovers each remote Node UID, observations from
# the existing Links provide the underlay candidate, and every missing pair
# must become a directly connected runtime Link.
for node in ${nodes}; do
  pid=$(cat "${runtime}/${node}.pid")
  kill -TERM "${pid}"
done
for node in ${nodes}; do
  pid=$(cat "${runtime}/${node}.pid")
  wait "${pid}" || true
done
pids=
python3 "${generator}" "${runtime}" "${babel_rs}" dynamic-links
if grep -q '"routes"' "${runtime}"/*.json; then
  echo "Dynamic Link NodeSpec unexpectedly contains static routes" >&2
  exit 1
fi
for node in ${nodes}; do
  ns=$(namespace "${node}")
  ip netns exec "${ns}" "${velvetd}" --config "${runtime}/${node}.json" --reconcile-interval 5s >>"${runtime}/${node}.log" 2>&1 &
  pid=$!
  printf '%s\n' "${pid}" >"${runtime}/${node}.pid"
  pids="${pids} ${pid}"
done

expected_dynamic_links() {
  case $1 in
    ea|eb) echo 5;;
    r1) echo 4;;
    r2) echo 3;;
    r3) echo 5;;
    xa|xb|xc) echo 6;;
  esac
}
wait_dynamic_links() {
  node=$1; expected=$(expected_dynamic_links "${node}"); attempt=0
  while :; do
    ip netns exec "$(namespace "${node}")" "${velvetctl}" status --config "${runtime}/${node}.json" >"${runtime}/${node}.dynamic-status" 2>/dev/null || true
    grep -q "\"dynamic_links\":${expected}" "${runtime}/${node}.dynamic-status" 2>/dev/null && return
    attempt=$((attempt + 1))
    test "${attempt}" -lt 120 || { echo "${node}: expected ${expected} dynamic Links" >&2; exit 1; }
    sleep 1
  done
}
for node in ${nodes}; do wait_dynamic_links "${node}"; done

# xc is passive in the generated NodeSpec: active peers must build all six
# missing Links toward it, while xc must never originate a Proposal itself.
if grep -q '"event":"velvet-dynamic-attempt","status":"proposed"' "${runtime}/xc.log"; then
  echo "xc: passive Dynamic Link mode originated a Proposal" >&2
  exit 1
fi
grep -q '"event":"velvet-dynamic-attempt","status":"accepted"' "${runtime}/xc.log"

# A complete eight-node mesh has seven Babel interfaces at every node: its
# original static neighbors plus all complementary Dynamic Links. Interface
# glob reconciliation and cleanup of declined Proposals are asynchronous with
# respect to VFP Link commit. Require the final kernel set within the same bound.
wait_babel_mesh() {
  node=$1; attempt=0
  while :; do
    ip netns exec "$(namespace "${node}")" "${velvetctl}" status --config "${runtime}/${node}.json" >"${runtime}/${node}.dynamic-status"
    interfaces=$(ip netns exec "$(namespace "${node}")" wg show interfaces)
    set -- ${interfaces}
    dynamic_count=0
    for interface in "$@"; do
      case ${interface} in vdl-*) dynamic_count=$((dynamic_count + 1));; esac
    done
    if grep -q '"attached_interfaces":7' "${runtime}/${node}.dynamic-status" &&
       grep -q "\"dynamic_links\":$(expected_dynamic_links "${node}")" "${runtime}/${node}.dynamic-status" &&
       test "$#" -eq 7 && test "${dynamic_count}" -eq "$(expected_dynamic_links "${node}")"; then
      return
    fi
    attempt=$((attempt + 1))
    test "${attempt}" -lt 60 || { echo "${node}: mesh did not settle to seven Babel/kernel interfaces: ${interfaces}" >&2; exit 1; }
    sleep 1
  done
}
for node in ${nodes}; do
  wait_babel_mesh "${node}"
done

# The Dynamic Link contributes an adjacent loopback route, and Babel exports
# domain reachability over that new interface. End-to-end loopback and Plan
# traffic must remain converged after the topology changes from sparse to mesh.
wait_route_device() {
  family=$1; table=$2; prefix=$3; protocol=$4; device=$5; attempt=0
  while :; do
    route=$(ip -n "$(namespace ea)" "${family}" route show table "${table}" exact "${prefix}" proto "${protocol}")
    echo "${route}" | grep -q "dev ${device}" && return
    attempt=$((attempt + 1))
    test "${attempt}" -lt 60 || {
      echo "ea: ${prefix} did not converge to ${device}: ${route}" >&2
      exit 1
    }
    sleep 1
  done
}
wait_route_device -6 20000 fd78:abcd::8/128 202 vdl-xc-2000
wait_route_device -4 20030 10.60.2.0/24 203 vdl-xb-2000
test -z "$(ip -n "$(namespace ea)" -4 route show table main dev vdl-xc-2000)"
test -z "$(ip -n "$(namespace ea)" -6 route show table main dev vdl-xc-2000 | grep -v '^fe80::/64 ' || true)"
test -z "$(ip -n "$(namespace ea)" -6 route show table main dev vv-loop | grep -v '^fe80::/64 ' || true)"
ip -n "$(namespace ea)" -o -6 addr show dev vv-loop scope global | grep -q noprefixroute
echo "Dynamic Link mesh routes: PASS"
for source in ${nodes}; do
  for index in 1 2 3 4 5 6 7 8; do
    [ "${index}" = "$(loopback_index "${source}")" ] && continue
    wait_ping6 "${source}" "fd78:abcd::${index}"
  done
done
wait_ping4 ea 10.100.30.1 10.60.2.1
wait_ping4 eb 10.100.31.1 10.60.3.1
echo "Dynamic Link mesh connectivity: PASS"

# An equivalent effective reload is a no-op and therefore preserves learned
# Dynamic Links rather than deleting and relearning them.
before=$(ip -n "$(namespace ea)" -o link show vdl-xc-2000 | awk -F: '{print $1}')
ip netns exec "$(namespace ea)" "${velvetctl}" reload --config "${runtime}/ea.json" >"${runtime}/dynamic-reload.log"
ip netns exec "$(namespace ea)" "${velvetctl}" status --config "${runtime}/ea.json" >"${runtime}/ea.dynamic-status"
grep -q '"config_generation":1' "${runtime}/ea.dynamic-status"
grep -q '"dynamic_links":5' "${runtime}/ea.dynamic-status"
after=$(ip -n "$(namespace ea)" -o link show vdl-xc-2000 | awk -F: '{print $1}')
test "${before}" = "${after}"
echo "Dynamic Link equivalent reload preservation: PASS"

echo "velvet managed babel-rs dynamic routing and Dynamic Link mesh E2E: PASS"
