#!/bin/sh
set -eu

velvetd=${1:?usage: netns-core-crud.sh /path/to/velvetd}
test -x "${velvetd}" || { echo "velvetd is not executable: ${velvetd}" >&2; exit 2; }
test "$(id -u)" -eq 0 || { echo "netns E2E must run as root" >&2; exit 2; }
for command in ip wg ping awk grep mktemp tr wc cut kill python3; do command -v "${command}" >/dev/null || { echo "missing command: ${command}" >&2; exit 2; }; done

suffix=$$
ns_a="vc-a-${suffix}"
ns_b="vc-b-${suffix}"
ns_c="vc-c-${suffix}"
bridge="vc-br-${suffix}"
runtime=$(mktemp -d /tmp/velvet-core-crud.XXXXXXXX)
pid_a=
pid_b=
pid_c=

diagnose_namespace() {
  namespace=$1
  ip -n "${namespace}" -details link show >&2 2>/dev/null || true
  ip -n "${namespace}" -details route show table all >&2 2>/dev/null || true
  ip -n "${namespace}" -6 -details route show table all >&2 2>/dev/null || true
  ip -n "${namespace}" -details rule show >&2 2>/dev/null || true
  ip -n "${namespace}" -6 -details rule show >&2 2>/dev/null || true
}

cleanup() {
  status=$?
  if test "${status}" -ne 0; then
    for log_file in "${runtime}"/*.log; do test ! -f "${log_file}" || cat "${log_file}" >&2; done
    diagnose_namespace "${ns_a}"
    diagnose_namespace "${ns_b}"
    diagnose_namespace "${ns_c}"
  fi
  test -z "${pid_a}" || kill "${pid_a}" 2>/dev/null || true
  test -z "${pid_b}" || kill "${pid_b}" 2>/dev/null || true
  test -z "${pid_c}" || kill "${pid_c}" 2>/dev/null || true
  ip netns del "${ns_a}" 2>/dev/null || true
  ip netns del "${ns_b}" 2>/dev/null || true
  ip netns del "${ns_c}" 2>/dev/null || true
  ip link del "ra-${suffix}" 2>/dev/null || true
  ip link del "rb-${suffix}" 2>/dev/null || true
  ip link del "rc-${suffix}" 2>/dev/null || true
  ip link del "${bridge}" 2>/dev/null || true
  python3 - "${runtime}" <<'PYCLEAN'
import json, pathlib, sys, uuid
for path in pathlib.Path(sys.argv[1]).glob("*.json"):
    try:
        uid = str(uuid.UUID(json.loads(path.read_text())["node"]["uid"]["uuid"]))
    except (ValueError, KeyError):
        continue
    directory = pathlib.Path("/var/lib/velvet") / uid
    for name in ("dynamic-link-revision", "dynamic-link-revision.lock"):
        (directory / name).unlink(missing_ok=True)
    try:
        directory.rmdir()
    except OSError:
        pass
PYCLEAN
  rm -rf -- "${runtime}"
}
trap cleanup EXIT INT TERM

wait_cluster() {
  # --once exits on local completion, which can close a control session before
  # its peer finishes. Keep all nodes running until the whole fixture is ready.
  python3 - "${a_config}" "${runtime}/b.json" "${runtime}/c.json" <<'PYREADY'
import json, socket, sys, time
from pathlib import Path
configs = [json.loads(Path(path).read_text()) for path in sys.argv[1:]]
deadline = time.monotonic() + 40
last = None
while time.monotonic() < deadline:
    ready = True
    for config in configs:
        uid = config['node']['uid']['uuid']
        try:
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(0.5)
                sock.connect(f'/run/velvet/{uid}/velvetd.ctl')
                with sock.makefile('rwb') as stream:
                    json.loads(stream.readline())
                    stream.write(b'{"api_version":1,"id":1,"command":"status","params":{}}\n')
                    stream.flush()
                    response = json.loads(stream.readline())
            status = response['result']
            assert response['ok'] and status['ready'], response
            actual = status['runtime']['established_links']
            assert actual == len(config['peers']), (uid, actual)
        except (OSError, ValueError, KeyError, AssertionError) as error:
            ready, last = False, str(error)
    if ready:
        break
    time.sleep(0.25)
else:
    raise SystemExit(f'velvetd cluster did not establish every Link: {last}')
PYREADY
  kill "${pid_a}" "${pid_b}" "${pid_c}"
  wait "${pid_a}"
  wait "${pid_b}"
  wait "${pid_c}"
  pid_a=
  pid_b=
  pid_c=
}

start_cluster() {
  a_config=$1
  run_name=$2
  ip netns exec "${ns_a}" "${velvetd}" --config "${a_config}" >"${runtime}/a-${run_name}.log" 2>&1 &
  pid_a=$!
  ip netns exec "${ns_b}" "${velvetd}" --config "${runtime}/b.json" >"${runtime}/b-${run_name}.log" 2>&1 &
  pid_b=$!
  ip netns exec "${ns_c}" "${velvetd}" --config "${runtime}/c.json" >"${runtime}/c-${run_name}.log" 2>&1 &
  pid_c=$!
  wait_cluster
  echo "velvet Core CRUD cluster ${run_name}: ready and stopped"
}

umask 077
wg genkey >"${runtime}/a.key"
wg genkey >"${runtime}/b.key"
wg genkey >"${runtime}/c.key"
wg pubkey <"${runtime}/a.key" >"${runtime}/a.pub"
wg pubkey <"${runtime}/b.key" >"${runtime}/b.pub"
wg pubkey <"${runtime}/c.key" >"${runtime}/c.pub"
wg genpsk >"${runtime}/fabric.psk"
a_private=$(tr -d '\n' <"${runtime}/a.key")
b_private=$(tr -d '\n' <"${runtime}/b.key")
c_private=$(tr -d '\n' <"${runtime}/c.key")
a_public=$(tr -d '\n' <"${runtime}/a.pub")
b_public=$(tr -d '\n' <"${runtime}/b.pub")
c_public=$(tr -d '\n' <"${runtime}/c.pub")
fabric_psk=$(tr -d '\n' <"${runtime}/fabric.psk")

ip netns add "${ns_a}"
ip netns add "${ns_b}"
ip netns add "${ns_c}"
ip link add "${bridge}" type bridge
ip link set "${bridge}" up

ip link add "ra-${suffix}" type veth peer name "na-${suffix}"
ip link add "rb-${suffix}" type veth peer name "nb-${suffix}"
ip link add "rc-${suffix}" type veth peer name "nc-${suffix}"
ip link set "ra-${suffix}" master "${bridge}"
ip link set "rb-${suffix}" master "${bridge}"
ip link set "rc-${suffix}" master "${bridge}"
ip link set "ra-${suffix}" up
ip link set "rb-${suffix}" up
ip link set "rc-${suffix}" up
ip link set "na-${suffix}" netns "${ns_a}"
ip link set "nb-${suffix}" netns "${ns_b}"
ip link set "nc-${suffix}" netns "${ns_c}"
ip -n "${ns_a}" link set "na-${suffix}" name underlay0
ip -n "${ns_b}" link set "nb-${suffix}" name underlay0
ip -n "${ns_c}" link set "nc-${suffix}" name underlay0
ip -n "${ns_a}" link set lo up
ip -n "${ns_b}" link set lo up
ip -n "${ns_c}" link set lo up
ip -n "${ns_a}" address add 192.0.2.1/24 dev underlay0
ip -n "${ns_b}" address add 192.0.2.2/24 dev underlay0
ip -n "${ns_c}" address add 192.0.2.3/24 dev underlay0
ip -n "${ns_a}" link set underlay0 up
ip -n "${ns_b}" link set underlay0 up
ip -n "${ns_c}" link set underlay0 up

ip -n "${ns_a}" link add access0 type dummy
ip -n "${ns_a}" address add 10.100.1.1/24 dev access0
ip -n "${ns_a}" link set access0 up
ip -n "${ns_c}" link add service0 type dummy
ip -n "${ns_c}" address add 192.168.20.1/24 dev service0
ip -n "${ns_c}" link set service0 up

cat >"${runtime}/a.json" <<EOF
{
  "api_version": "velvet.io/v1alpha2",
  "kind": "NodeSpec",
  "fabric": {
    "psk": "${fabric_psk}",
    "link_prefix_v4": "10.240.0.0/16",
    "link_prefix_v6": "fd77::/48",
    "loopback_prefix_v6": "fd78:1234:5678::/48",
    "routing_table_id": 20000,
    "static_routes": {
      "b": [
        "fd78:1234:5678::3/128"
      ]
    }
  },
  "node": {
    "uid": {
      "name": "a",
      "uuid": "10000000-0000-4000-8000-000000000001"
    },
    "private_key": "${a_private}",
    "loopback_address_v6": "fd78:1234:5678::1"
  },
  "peers": [
    {
      "name": "b",
      "public_key": "${b_public}",
      "endpoints": [
        "192.0.2.2:51002"
      ],
      "interface_name": "vl-a-b",
      "listen_ports": 51001
    }
  ],
  "domains": {
    "production": {
      "source_prefixes": [
        "10.100.1.0/24"
      ],
      "source_table_id": 20001,
      "static_routes": {
        "b": [
          "192.168.20.0/24"
        ]
      },
      "announcements": [
        "10.100.1.0/24"
      ]
    }
  }
}
EOF

cat >"${runtime}/b.json" <<EOF
{
  "api_version": "velvet.io/v1alpha2",
  "kind": "NodeSpec",
  "fabric": {
    "psk": "${fabric_psk}",
    "link_prefix_v4": "10.240.0.0/16",
    "link_prefix_v6": "fd77::/48",
    "loopback_prefix_v6": "fd78:1234:5678::/48",
    "routing_table_id": 20000
  },
  "node": {
    "uid": {
      "name": "b",
      "uuid": "10000000-0000-4000-8000-000000000002"
    },
    "private_key": "${b_private}",
    "loopback_address_v6": "fd78:1234:5678::2"
  },
  "peers": [
    {
      "name": "a",
      "public_key": "${a_public}",
      "endpoints": [
        "192.0.2.1:51001"
      ],
      "interface_name": "vl-b-a",
      "listen_ports": 51002
    },
    {
      "name": "c",
      "public_key": "${c_public}",
      "endpoints": [
        "192.0.2.3:51004"
      ],
      "interface_name": "vl-b-c",
      "listen_ports": 51003
    }
  ],
  "domains": {
    "production": {
      "source_prefixes": [
        "10.100.1.0/24"
      ],
      "source_table_id": 20001,
      "static_routes": {
        "c": [
          "192.168.20.0/24"
        ],
        "a": [
          "10.100.1.0/24"
        ]
      }
    }
  }
}
EOF

cat >"${runtime}/c.json" <<EOF
{
  "api_version": "velvet.io/v1alpha2",
  "kind": "NodeSpec",
  "fabric": {
    "psk": "${fabric_psk}",
    "link_prefix_v4": "10.240.0.0/16",
    "link_prefix_v6": "fd77::/48",
    "loopback_prefix_v6": "fd78:1234:5678::/48",
    "routing_table_id": 20000,
    "static_routes": {
      "b": [
        "fd78:1234:5678::1/128"
      ]
    }
  },
  "node": {
    "uid": {
      "name": "c",
      "uuid": "10000000-0000-4000-8000-000000000003"
    },
    "private_key": "${c_private}",
    "loopback_address_v6": "fd78:1234:5678::3"
  },
  "peers": [
    {
      "name": "b",
      "public_key": "${b_public}",
      "endpoints": [
        "192.0.2.2:51003"
      ],
      "interface_name": "vl-c-b",
      "listen_ports": 51004
    }
  ],
  "domains": {
    "production": {
      "source_prefixes": [
        "10.100.1.0/24"
      ],
      "announcements": [
        "192.168.20.0/24"
      ],
      "source_table_id": 20001,
      "static_routes": {
        "b": [
          "10.100.1.0/24"
        ]
      }
    }
  }
}
EOF

start_cluster "${runtime}/a.json" initial

for log_file in "${runtime}"/*-initial.log; do grep -q '"event":"velvet-link-established"' "${log_file}"; done
if ! ip -n "${ns_a}" -6 route show table 20000 exact fd78:1234:5678::3/128 dev vl-a-b proto 201 | grep -q fd78:1234:5678::3; then
  echo "missing A-to-C static loopback route" >&2
  ip -n "${ns_a}" -6 -details route show table 20000 >&2 || true
  exit 1
fi
if ! ip -n "${ns_b}" route show table 20001 exact 192.168.20.0/24 dev vl-b-c proto 201 | grep -q 192.168.20.0/24; then
  echo "missing B service route" >&2
  ip -n "${ns_b}" -details route show table 20001 >&2 || true
  ip -n "${ns_b}" -details route show table 20000 >&2 || true
  exit 1
fi
ip -n "${ns_b}" route show table 20000 exact 10.100.1.0/24 dev vl-b-a proto 201 | grep -q 10.100.1.0/24
ip -n "${ns_c}" route show table 20001 type throw exact 192.168.20.0/24 proto 201 | grep -q 192.168.20.0/24
ip -n "${ns_b}" -details rule show | grep -q 'from 10.100.1.0/24 lookup 20001 proto 201'
test "$(ip netns exec "${ns_b}" sh -c 'cat /proc/sys/net/ipv4/ip_forward')" = 1
test "$(ip netns exec "${ns_b}" sh -c 'cat /proc/sys/net/ipv6/conf/all/forwarding')" = 1
b_link4=$(ip -n "${ns_b}" -o -4 address show dev vl-b-a scope global | awk 'NR == 1 {print $4}' | cut -d/ -f1)
b_link6=$(ip -n "${ns_b}" -o -6 address show dev vl-b-a scope global | awk 'NR == 1 {print $4}' | cut -d/ -f1)
if test -z "${b_link4}" || test -z "${b_link6}" || \
   ! ip -n "${ns_a}" route show table 20000 dev vl-a-b proto 202 | grep -q '10.240.' || \
   ! ip -n "${ns_a}" -6 route show table 20000 dev vl-a-b proto 202 | grep -q 'fd77:'; then
  echo "numbered Link state is incomplete: peer_v4=${b_link4:-missing} peer_v6=${b_link6:-missing}" >&2
  ip -n "${ns_b}" -o address show dev vl-b-a >&2 || true
  ip -n "${ns_a}" -details route show table 20000 >&2 || true
  ip -n "${ns_a}" -6 -details route show table 20000 >&2 || true
  exit 1
fi
ip netns exec "${ns_a}" ping -c 1 -W 3 "${b_link4}" >/dev/null
ip netns exec "${ns_a}" ping -6 -c 1 -W 3 "${b_link6}" >/dev/null
ip netns exec "${ns_a}" ping -6 -c 1 -W 3 fd78:1234:5678::3 >/dev/null
ip -n "${ns_b}" -details rule show | grep -q 'to 10.100.1.0/24 lookup 20000 proto 201'
ip netns exec "${ns_a}" ping -c 1 -W 3 -I 10.100.1.1 192.168.20.1 >/dev/null

assert_numbered_routes() {
  test -z "$(ip -n "${ns_b}" -4 route show table main dev vl-b-a)"
  test -z "$(ip -n "${ns_b}" -6 route show table main dev vl-b-a | grep -v '^fe80::/64 ' || true)"
  test -z "$(ip -n "${ns_b}" -6 route show table main exact fd78:1234:5678::2/128)"
  ip -n "${ns_b}" -o -4 addr show dev vl-b-a scope global | grep -q noprefixroute
  ip -n "${ns_b}" -o -6 addr show dev vl-b-a scope global | grep -q noprefixroute
  ip -n "${ns_b}" -6 route show table local exact fd78:1234:5678::2/128 | grep -q 'local .*dev vv-loop'
  ip -n "${ns_b}" -4 route show table main exact 192.0.2.0/24 | grep -q 192.0.2.0/24
  ip -n "${ns_a}" -6 route get "${b_control6}" oif vl-a-b | grep -q 'dev vl-a-b'
}
b_control6=$(ip -n "${ns_b}" -o -6 addr show dev vl-b-a scope link | awk 'NR == 1 {print $4}' | cut -d/ -f1)
assert_numbered_routes

# Simulate addresses left by an older version on a retained owned Link.
ip -n "${ns_b}" -4 addr del "${b_link4}/30" dev vl-b-a
ip -n "${ns_b}" -4 addr add "${b_link4}/30" dev vl-b-a
ip -n "${ns_b}" -6 addr del "${b_link6}/126" dev vl-b-a
ip -n "${ns_b}" -6 addr add "${b_link6}/126" dev vl-b-a nodad
ip -n "${ns_b}" -4 route show table main dev vl-b-a proto kernel | grep -q '10.240.'
ip -n "${ns_b}" -6 route show table main dev vl-b-a proto kernel | grep -q 'fd77:'
start_cluster "${runtime}/a.json" warm-prefixes
assert_numbered_routes
ip netns exec "${ns_a}" ping -c 1 -W 3 "${b_link4}" >/dev/null
ip netns exec "${ns_a}" ping -6 -c 1 -W 3 "${b_link6}" >/dev/null

ip -n "${ns_a}" route add blackhole 203.0.113.0/24 table 20000 proto 204
ip -n "${ns_a}" rule add priority 32000 to 203.0.113.0/24 lookup 20000 protocol 204

cat >"${runtime}/a-updated.json" <<EOF
{
  "api_version": "velvet.io/v1alpha2",
  "kind": "NodeSpec",
  "fabric": {
    "psk": "${fabric_psk}",
    "link_prefix_v4": "10.240.0.0/16",
    "link_prefix_v6": "fd77::/48",
    "loopback_prefix_v6": "fd78:1234:5678::/48",
    "routing_table_id": 21000,
    "static_routes": {
      "b": [
        "fd78:1234:5678::3/128"
      ]
    }
  },
  "node": {
    "uid": {
      "name": "a",
      "uuid": "10000000-0000-4000-8000-000000000001"
    },
    "private_key": "${a_private}",
    "loopback_address_v6": "fd78:1234:5678::1"
  },
  "peers": [
    {
      "name": "b",
      "public_key": "${b_public}",
      "endpoints": [
        "192.0.2.2:51002"
      ],
      "interface_name": "vl-a-b-new",
      "listen_ports": 51001
    }
  ]
}
EOF

start_cluster "${runtime}/a-updated.json" updated

if ip -n "${ns_a}" link show vl-a-b >/dev/null 2>&1; then
    echo "stale interface vl-a-b still exists" >&2
    exit 1
fi
ip -n "${ns_a}" link show vl-a-b-new >/dev/null
test -z "$(ip -n "${ns_a}" -6 route show table 20000 proto 201 2>/dev/null)"
test -z "$(ip -n "${ns_a}" -6 route show table 20000 proto 202 2>/dev/null)"
test -z "$(ip -n "${ns_a}" route show table 20001 proto 201 2>/dev/null)"
test -z "$(ip -n "${ns_a}" -6 route show table 20001 proto 201 2>/dev/null)"
test -z "$(ip -n "${ns_a}" -details rule show | grep 'lookup \(20000\|20001\) proto 201' || true)"
test -z "$(ip -n "${ns_a}" -6 -details rule show | grep 'lookup \(20000\|20001\) proto 201' || true)"
ip -n "${ns_a}" route show table 20000 exact 203.0.113.0/24 proto 204 | grep -q 203.0.113.0/24
ip -n "${ns_a}" -details rule show | grep -q 'to 203.0.113.0/24 lookup 20000 proto 204'
ip -n "${ns_a}" -6 route show table 21000 exact fd78:1234:5678::3/128 dev vl-a-b-new proto 201 | grep -q fd78:1234:5678::3
ip -n "${ns_a}" link show access0 >/dev/null

echo "velvet three-node Core routing and ownership CRUD E2E: PASS"
