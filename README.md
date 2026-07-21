# nic_diag.py — Multi-NIC / Multi-Proxy Egress Diagnostic Tool

A single-file Python 3 tool for diagnosing why a Linux host with many NICs
(e.g. 17) sends all its proxy traffic out of **one** interface, while an
identically-purposed host correctly spreads traffic across **all** of them.

It answers three questions:

1. **What would the kernel do?** For every (local IP × proxy) combination,
   which interface does the routing table actually select?
2. **What is different between the working host and the broken host?**
   Snapshot both, diff them, get the exact missing configuration generated.
3. **Does each NIC physically work?** Force traffic out of every NIC and
   verify — from inside the tool — that packets really left that interface.

---

## Requirements

- Linux with the `ip` command (iproute2 — present on all mainstream distros)
- Python 3.6+ (standard library only, nothing to `pip install`)
- Root (or `CAP_NET_RAW`) **only** for the forced-egress test
  (`SO_BINDTODEVICE`). `snapshot`, `compare`, and `test --no-dev`'s route
  audit need no privileges. Snapshots are read-only — safe on production.

## Install

```bash
# copy nic_diag.py to each host you want to inspect, then:
chmod +x nic_diag.py
./nic_diag.py --help      # prints usage
./nic_diag.py notes       # prints the background explanation
```

---

## Subcommands at a glance

| Command    | Root? | Changes host? | Purpose                                        |
|------------|-------|---------------|------------------------------------------------|
| `snapshot` | no    | no            | Record routing state + full route matrix       |
| `compare`  | no    | no            | Diff good vs bad snapshot, generate the fix    |
| `test`     | yes*  | no            | Actively connect per NIC and verify egress     |
| `notes`    | no    | no            | Explain the underlying Linux behaviour         |

\* `test --no-dev` runs unprivileged; only the `SO_BINDTODEVICE` pass needs
root.

---

## Recommended workflow

### Step 1 — Snapshot both hosts

On the **working** host and the **broken** host (same proxy list on both,
comma-separated, IPs preferred over hostnames):

```bash
./nic_diag.py snapshot 192.168.10.5,192.168.10.6,192.168.10.7 -o /tmp/net-good.txt   # working host
./nic_diag.py snapshot 192.168.10.5,192.168.10.6,192.168.10.7 -o /tmp/net-bad.txt    # broken host
```

Each snapshot records: hostname, addresses, `ip rule show`, the main and all
routing tables, `rp_filter` sysctls, and the **route matrix** — one line per
(local IP × proxy) showing the egress device the kernel would choose.

### Step 2 — Compare

Copy both files to one machine and run:

```bash
./nic_diag.py compare /tmp/net-good.txt /tmp/net-bad.txt
```

The report has four parts:

- **[ip rules]** — whether the good host uses policy routing ("design A:
  source-routed") or has no custom rules ("design B: destination-routed"),
  and which rules the bad host is missing.
- **[route matrix]** — per host: how many distinct egress devices are used,
  how many pairs egress via the source's own NIC, and per-proxy device lists.
  A broken host typically shows *1 distinct egress dev* across the whole
  matrix — that is the single-NIC tcpdump symptom, proven.
- **[rp_filter]** — strict reverse-path filtering present on the bad host but
  not the good one (silently drops asymmetric replies → hangs/timeouts).
- **VERDICT** — plain-language conclusion **plus generated fix commands**:
  - good host is source-routed → per-NIC routing table + `ip rule` commands
    for the bad host (you fill in each NIC's gateway where it prints
    `<GW-for-...>`)
  - good host is destination-routed → per-proxy `/32` host-route commands
  - no routing differences → the fault is in the application (see below)

### Step 3 — Apply the fix on the broken host

Apply the generated commands (verify gateways first), e.g. for a
source-routed design:

```bash
echo '100 t_eth5' >> /etc/iproute2/rt_tables
ip route add 10.0.5.0/24 dev eth5 src 10.0.5.20 table t_eth5
ip route add default via 10.0.5.1 dev eth5 table t_eth5
ip rule  add from 10.0.5.20 lookup t_eth5
# ... repeat per NIC
sysctl -w net.ipv4.conf.all.rp_filter=2   # if the compare flagged rp_filter
```

**These commands do not survive a reboot.** Persist them via your network
stack once verified:

- **netplan**: per-NIC `routes:` entries with `table:` plus a
  `routing-policy:` block (`from: <nic-ip>`, `table: <id>`)
- **systemd-networkd**: `[Route] Table=` and `[RoutingPolicyRule] From=`
  in each `.network` file
- **NetworkManager**: `ipv4.route-table` and `ipv4.routing-rules` per profile
- **rp_filter**: drop a file in `/etc/sysctl.d/`

### Step 4 — Verify with the active test

Two modes. The **matrix** mode tests every local IP against every proxy:

```bash
sudo ./nic_diag.py test 192.168.10.5,192.168.10.6 3128 --no-dev
```

The **pair-file** mode tests exactly the NIC→proxy assignments your real
application uses — this is the mode to trust for sign-off:

```bash
cat > /tmp/pairs.txt <<'EOF'
# localIp     proxy[:port]     (port defaults to 3128)
10.0.5.20     192.168.10.5:3128
10.0.6.20     192.168.10.6:3128
EOF

sudo ./nic_diag.py test --map /tmp/pairs.txt --no-dev   # pass 1: as the app sees it
sudo ./nic_diag.py test --map /tmp/pairs.txt            # pass 2: forced per-NIC
```

Run it **twice**:

- **Pass 1 (`--no-dev`)** binds the source IP exactly like a well-behaved
  application would, with no device pinning. This is what your C# app
  experiences. All-green here = the host is fixed.
- **Pass 2 (no flag)** additionally pins each socket to its NIC with
  `SO_BINDTODEVICE`, proving each physical path works independently of the
  routing table. Needs root.

Per pair the output shows three checks:

```
=== 10.0.5.20 (eth5)  ->  192.168.10.5:3128 ===
  route  : OK   kernel routes via 'eth5'
  connect: OK   local ('10.0.5.20', 51442) -> ('192.168.10.5', 3128)
  txverif: OK   eth5 tx_packets +5 during connect
```

| Line      | Meaning                                                        |
|-----------|----------------------------------------------------------------|
| `route`   | `ip route get <proxy> from <ip>` — would the kernel pick the NIC that owns this IP? `BAD ... via eth0` for every pair = routing collapse, the classic cause. |
| `rpfilt`  | Warning if strict `rp_filter=1` on that NIC.                   |
| `connect` | TCP handshake result with the source bound (and device pinned in pass 2). |
| `txverif` | Did `tx_packets` on the intended NIC increase during the connect? Independent proof packets left the right interface — a built-in tcpdump-lite. |

Exit code is `0` only when every pair passes **and** the route audit is
clean, so it can drop straight into a CI/deployment health check.

### Step 5 — Cross-check with tcpdump (optional but convincing)

In a second terminal while pass 1 runs:

```bash
sudo tcpdump -ni eth5 host 192.168.10.5 and port 3128
```

Repeat per NIC of interest. Seeing SYNs on each expected interface is the
final ground truth.

---

## Interpreting common results

| Symptom | Diagnosis | Action |
|---|---|---|
| `route: BAD ... via eth0` on nearly every pair | No source-based routing; kernel collapses onto the default-route NIC | Apply the policy-routing fix from `compare` |
| Pass 2 `connect: FAIL ... unreachable` on a NIC | That NIC has no route/gateway to the proxy at all | Add `default via <gw> dev <nic> table <t>` for it |
| Pass 2 connects, `txverif: BAD` or timeout | Packets left the NIC but replies died — usually strict `rp_filter`, or the proxy/network drops the source | `rp_filter=2`; check the return path |
| `route: OK` everywhere but the real app still uses one NIC | Host is fine; the application is at fault | See "Application checklist" below |
| `txverif: OK` with a huge `+N` on a busy NIC | Background traffic inflating the counter | Treat as heuristic; confirm with tcpdump |

## Application checklist (C#/.NET)

If the host passes `test --no-dev` on all pairs but production traffic still
uses one NIC, the problem is in the application:

- `Socket.Bind(new IPEndPoint(nicIp, 0))` must be called **before**
  `Connect()`. Binding after connect, or not at all, lets the kernel pick
  the default source.
- With `HttpClient`, the default handler never binds. Use a
  `SocketsHttpHandler` with a `ConnectCallback` that creates the socket,
  binds the intended local IP, then connects.
- Use **one handler / connection pool per source IP**. A single shared
  `HttpClient` pools and reuses established connections, funnelling all
  requests through whichever connection was created first.
- Do not use `SO_BINDTODEVICE` in production — fix routing instead; the
  option needs root and hides misconfiguration.

## FAQ

**Does snapshot/compare change anything on my hosts?**
No. Both are strictly read-only (`ip ... show`, `ip route get`, sysctl reads).

**Why does the tool send `\r\n` after connecting?**
A couple of harmless bytes make the `tx_packets` delta unambiguous. Proxies
ignore or reject it; the connection is closed immediately either way.

**Hostname resolution fails ("Name or service not known").**
Use the proxy's IP address instead of a hostname — DNS on a multi-homed box
can itself be NIC-dependent.

**Can I test only some NICs?**
Matrix mode accepts explicit local IPs after the port:
`sudo ./nic_diag.py test <proxies> 3128 --no-dev 10.0.5.20 10.0.6.20` —
or just list only those pairs in the `--map` file.

**IPv6?**
The tool is IPv4-only. The same concepts apply to IPv6 (`ip -6 rule`, etc.)
but are not implemented here.
