#!/usr/bin/env python3
"""nic_diag.py — diagnose why a multi-NIC Linux host sends traffic via one NIC
when connecting to MULTIPLE proxies.

Subcommands:

  snapshot  Collect this host's network/routing state, incl. the full routing
            MATRIX (every local IP x every proxy: which dev would the kernel
            use). Run on BOTH the working and broken host. No root needed.

  compare   Diff two snapshots (good vs bad), work out whether the good host
            is source-routed (policy rules) or destination-routed (proxy per
            subnet), and generate fix commands for the bad host.

  test      Active test. Either the full matrix (every local IP -> every
            proxy) or your app's real NIC->proxy pairing via --map. Per pair:
            route audit, bind + optional SO_BINDTODEVICE + connect, tx_packets
            verification. --no-dev = what a normal application experiences.

  notes     Background explanation and persistence guidance.

Usage:
  ./nic_diag.py snapshot <proxy1,proxy2,...> [-o file]
  ./nic_diag.py compare <good-snapshot> <bad-snapshot>
  sudo ./nic_diag.py test <proxy1,proxy2,...> <port> [--no-dev] [localIp ...]
  sudo ./nic_diag.py test --map <pairfile> [--no-dev]
  ./nic_diag.py notes

Pair file format (one line per app connection, port optional -> 3128):
  10.0.5.20  192.168.10.5:3128
  10.0.6.20  192.168.10.6:3128

Typical workflow:
  good$  ./nic_diag.py snapshot 192.168.10.5,192.168.10.6 -o /tmp/net-good.txt
  bad$   ./nic_diag.py snapshot 192.168.10.5,192.168.10.6 -o /tmp/net-bad.txt
  any$   ./nic_diag.py compare /tmp/net-good.txt /tmp/net-bad.txt
  bad$   sudo ./nic_diag.py test --map /tmp/pairs.txt --no-dev
"""

import re
import socket
import subprocess
import sys
import time
from pathlib import Path

SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)
DEFAULT_PORT = 3128

NOTES = """
================================ NOTES =======================================

TWO WAYS A MULTI-NIC, MULTI-PROXY HOST CAN WORK

  A) SOURCE-ROUTED: policy routing. One routing table per NIC and rules like
         ip rule add from <nic-ip> lookup <per-nic-table>
     The application binds each connection to a NIC's IP, and that source
     address selects the egress table. Any proxy reachable from any NIC.
     Visible in `ip rule show` on the working host.

  B) DESTINATION-ROUTED: each proxy sits on (or behind) a specific NIC's
     subnet, so the proxy's address alone picks the interface via the main
     routing table. No policy rules needed — but each proxy must only be
     reached via its NIC, and the app must pair proxy<->NIC consistently.

WHY THE BROKEN HOST USES ONE NIC
  Linux routes by destination. Without (A), and if all proxies are reachable
  through one gateway (no (B)), every connection egresses the default-route
  NIC regardless of what source IP the C# app binds. Binding sets the source
  ADDRESS on the packet, not the interface. Hence tcpdump shows one NIC.

OTHER GOTCHAS
  - rp_filter=1 (strict): replies arriving "asymmetrically" are dropped ->
    hangs/timeouts. Multi-homed hosts usually want =2 (loose).
  - SO_BINDTODEVICE pins a socket to an interface regardless of routing
    (root/CAP_NET_RAW). Good for testing paths; in production fix routing
    instead and use plain bind()-before-connect.
  - App side: Bind() must happen before Connect(); use one connection pool /
    HttpClient handler per source IP (shared pools reuse one connection);
    in .NET use SocketsHttpHandler.ConnectCallback to bind.

MAKING FIXES PERSISTENT (raw `ip` commands vanish on reboot)
  netplan:          per-NIC `routes:` with `table:` + `routing-policy:`
  systemd-networkd: [Route] Table= and [RoutingPolicyRule] From=
  NetworkManager:   ipv4.route-table + ipv4.routing-rules per profile
==============================================================================
"""

# ----------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------

def sh(cmd: str) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=8)
        return (r.stdout + r.stderr).rstrip()
    except Exception as e:
        return f"<error running '{cmd}': {e}>"


def read_trim(path: str) -> str:
    try:
        return Path(path).read_text().strip()
    except OSError:
        return ""


def tx_packets(nic: str) -> int:
    v = read_trim(f"/sys/class/net/{nic}/statistics/tx_packets")
    return int(v) if v.isdigit() else -1


def local_ipv4_map() -> dict:
    """{ip: (nic, prefixlen)} for all up, non-loopback IPv4 addresses."""
    out = sh("ip -o -4 addr show up")
    mapping = {}
    for line in out.splitlines():
        m = re.match(r"\d+:\s+(\S+)\s+inet\s+([\d.]+)/(\d+)", line)
        if m and m.group(1) != "lo":
            mapping[m.group(2)] = (m.group(1), int(m.group(3)))
    return mapping


def resolve(host: str) -> str:
    try:
        return socket.gethostbyname(host)
    except socket.gaierror as e:
        sys.exit(f"cannot resolve '{host}': {e} — use the proxy's IP address instead")


def parse_proxies(arg: str):
    """'ip1,host2,ip3' -> [resolved ips]"""
    return [resolve(p.strip()) for p in arg.split(",") if p.strip()]


def routed_dev_for(dst: str, src: str) -> str:
    out = sh(f"ip route get {dst} from {src}")
    m = re.search(r"\bdev\s+(\S+)", out)
    return m.group(1) if m else "?"


# ----------------------------------------------------------------------------
# snapshot
# ----------------------------------------------------------------------------

def cmd_snapshot(argv):
    if not argv:
        sys.exit("usage: nic_diag.py snapshot <proxy1,proxy2,...> [-o outfile]")
    proxies = parse_proxies(argv[0])
    outfile = argv[argv.index("-o") + 1] if "-o" in argv else None

    lines = []
    def sec(title, content):
        lines.append(f"== {title} ==")
        lines.append(content)

    sec("hostname", sh("hostname"))
    sec("proxies", " ".join(proxies))
    sec("addresses", sh("ip -o -4 addr show"))
    sec("ip rules", sh("ip rule show"))
    sec("main table", sh("ip route show"))
    sec("all tables", "\n".join(
        l for l in sh("ip route show table all").splitlines()
        if not l.startswith(("local ", "broadcast "))))
    sec("rp_filter", sh(r"sysctl -a 2>/dev/null | grep '\.rp_filter'"))

    # full matrix: every local IP x every proxy
    matrix = []
    for ip, (nic, _) in local_ipv4_map().items():
        for px in proxies:
            matrix.append(f"{ip} ({nic}) x {px} -> dev {routed_dev_for(px, ip)}")
    sec("route matrix", "\n".join(matrix))

    text = "\n".join(lines) + "\n"
    if outfile:
        Path(outfile).write_text(text)
        print(f"snapshot written to {outfile}")
    else:
        print(text)
    return 0


# ----------------------------------------------------------------------------
# compare
# ----------------------------------------------------------------------------

def parse_snapshot(path: str) -> dict:
    text = Path(path).read_text()
    sections, current, buf = {}, None, []
    for line in text.splitlines():
        m = re.match(r"^== (.+) ==$", line)
        if m:
            if current:
                sections[current] = "\n".join(buf).strip()
            current, buf = m.group(1), []
        elif current:
            buf.append(line)
    if current:
        sections[current] = "\n".join(buf).strip()
    return sections


def norm_rules(section: str) -> set:
    out = set()
    for line in section.splitlines():
        rule = re.sub(r"^\d+:\s*", "", line.strip())
        if rule and rule not in ("from all lookup local",
                                 "from all lookup main",
                                 "from all lookup default"):
            out.add(rule)
    return out


def parse_matrix(section: str):
    """[(src, nic, proxy, dev)]"""
    rows = []
    for line in section.splitlines():
        m = re.match(r"([\d.]+)\s+\((\S+)\)\s+x\s+([\d.]+)\s+->\s+dev\s+(\S+)", line)
        if m:
            rows.append(m.groups())
    return rows


def cmd_compare(argv):
    if len(argv) != 2:
        sys.exit("usage: nic_diag.py compare <good-snapshot> <bad-snapshot>")
    good, bad = parse_snapshot(argv[0]), parse_snapshot(argv[1])
    gname = good.get("hostname", "good")
    bname = bad.get("hostname", "bad")
    print(f"Comparing GOOD={gname}  vs  BAD={bname}\n")

    problems = []

    # --- ip rules ---
    grules, brules = norm_rules(good.get("ip rules", "")), norm_rules(bad.get("ip rules", ""))
    missing, extra = grules - brules, brules - grules
    print("[ip rules]")
    if grules:
        print(f"  {gname} uses policy routing ({len(grules)} custom rule(s)) -> design (A): source-routed")
    else:
        print(f"  {gname} has NO custom rules -> likely design (B): destination-routed (proxy per subnet)")
    if missing:
        problems.append("rules")
        print(f"  MISSING on {bname}:")
        for r in sorted(missing):
            print(f"    {r}")
    if extra:
        print(f"  extra rules only on {bname}:")
        for r in sorted(extra):
            print(f"    {r}")

    # --- route matrix ---
    gmat, bmat = parse_matrix(good.get("route matrix", "")), \
                 parse_matrix(bad.get("route matrix", ""))
    def summarize(name, rows):
        devs = {d for *_, d in rows}
        selfr = sum(1 for _, nic, _, d in rows if nic == d)
        per_proxy = {}
        for _, _, px, d in rows:
            per_proxy.setdefault(px, set()).add(d)
        print(f"  {name}: {len(rows)} (srcIP x proxy) pairs -> {len(devs)} distinct egress dev(s); "
              f"{selfr}/{len(rows)} pairs egress via the source's own NIC")
        for px, dv in sorted(per_proxy.items()):
            print(f"    proxy {px}: dev(s) {', '.join(sorted(dv))}")
        return selfr, len(rows), devs
    print("\n[route matrix]")
    g_self, g_tot, g_devs = summarize(gname, gmat)
    b_self, b_tot, b_devs = summarize(bname, bmat)
    if b_tot and len(b_devs) == 1 and len(g_devs) > 1:
        problems.append("collapse")
        print(f"  -> {bname} collapses ALL proxy traffic onto {next(iter(b_devs))}")

    # --- rp_filter ---
    def rp_map(sec):
        return dict(re.findall(r"net\.ipv4\.conf\.(\S+)\.rp_filter\s*=\s*(\d)", sec))
    grp, brp = rp_map(good.get("rp_filter", "")), rp_map(bad.get("rp_filter", ""))
    strict = sorted(k for k, v in brp.items() if v == "1" and grp.get(k, v) != "1")
    print("\n[rp_filter]")
    if strict:
        problems.append("rp_filter")
        print(f"  strict (=1) on {bname} but not on {gname}: {', '.join(strict)}")
    else:
        print("  no meaningful differences")

    # --- verdict ---
    print("\n================= VERDICT =================")
    if "rules" in problems or "collapse" in problems:
        if grules:
            print(f"{gname} spreads load via SOURCE-based policy routing; {bname} lacks it.")
            print(f"Fix for {bname} (verify gateways before applying):\n")
            table_id, done = 100, set()
            for src, nic, _, dev in sorted(bmat):
                if nic == dev or nic in done or nic == "?":
                    continue
                done.add(nic)
                m = re.search(rf"\b{nic}\s+inet\s+{re.escape(src)}/(\d+)",
                              bad.get("addresses", ""))
                cidr = m.group(1) if m else "24"
                net = ".".join(src.split(".")[:3]) + ".0"
                t = f"t_{nic}"
                print(f"  echo '{table_id} {t}' >> /etc/iproute2/rt_tables")
                print(f"  ip route add {net}/{cidr} dev {nic} src {src} table {t}")
                print(f"  ip route add default via <GW-for-{nic}> dev {nic} table {t}")
                print(f"  ip rule  add from {src} lookup {t}")
                print()
                table_id += 1
        else:
            print(f"{gname} spreads load by DESTINATION: each proxy is reached via its own\n"
                  f"NIC/subnet (see per-proxy devs above). On {bname} the proxies are all\n"
                  f"reachable via one route — either add per-proxy host routes:\n")
            for px, dv in sorted({px: dv for _, _, px, dv in gmat}.items()):
                pass
            per_proxy_good = {}
            for _, nic, px, d in gmat:
                per_proxy_good.setdefault(px, d)
            for px, d in sorted(per_proxy_good.items()):
                print(f"  ip route add {px}/32 dev <equivalent-of-{d}> via <GW-on-that-NIC>")
            print(f"\n...or replicate {gname}'s subnet layout / add policy routing instead.")
        print("\nPersist via netplan/systemd-networkd (see `nic_diag.py notes`), then:\n"
              "  sudo ./nic_diag.py test <proxies> <port> --no-dev")
    elif "rp_filter" in problems:
        print(f"Routing matches but {bname} has strict rp_filter — replies likely dropped.\n"
              f"Fix: sysctl -w net.ipv4.conf.all.rp_filter=2 (and per-NIC), persist in\n"
              f"/etc/sysctl.d/.")
    else:
        print("No routing/rp_filter differences found -> suspect the application:\n"
              " - Bind() missing or after Connect()\n"
              " - shared HttpClient/connection pool reusing one connection for all proxies\n"
              "Run `sudo ./nic_diag.py test ... --no-dev` on both hosts; if both pass\n"
              "identically, instrument the app's socket setup.")
    return 2 if problems else 0


# ----------------------------------------------------------------------------
# test
# ----------------------------------------------------------------------------

def load_pairs(path: str):
    """pair file: '<localIp> <proxy[:port]>' per line -> [(src, proxyIp, port)]"""
    pairs = []
    for raw in Path(path).read_text().splitlines():
        line = raw.split("#")[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2:
            sys.exit(f"bad pair line: '{raw}' (expected: <localIp> <proxy[:port]>)")
        src, pxy = parts
        if ":" in pxy:
            host, port = pxy.rsplit(":", 1)
            pairs.append((src, resolve(host), int(port)))
        else:
            pairs.append((src, resolve(pxy), DEFAULT_PORT))
    return pairs


def test_one(src: str, nic: str, proxy_ip: str, port: int, use_dev: bool):
    """Returns (route_ok, connect_ok). Prints its own report lines."""
    routed = routed_dev_for(proxy_ip, src)
    route_ok = routed == nic
    print(f"  route  : {'OK  ' if route_ok else 'BAD '} kernel routes via '{routed}'"
          + ("" if route_ok else f" (expected {nic}) — source-based routing missing"))

    if read_trim(f"/proc/sys/net/ipv4/conf/{nic}/rp_filter") == "1":
        print(f"  rpfilt : WARN strict rp_filter=1 on {nic} (consider =2)")

    tx_before = tx_packets(nic)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)
    try:
        if use_dev and nic != "?":
            try:
                s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, (nic + "\0").encode())
            except PermissionError:
                print("  connect: FAIL SO_BINDTODEVICE needs root/CAP_NET_RAW — run with sudo")
                return route_ok, False
        s.bind((src, 0))
        s.connect((proxy_ip, port))
        s.sendall(b"\r\n")
        time.sleep(0.2)
        delta = tx_packets(nic) - tx_before
        print(f"  connect: OK   local {s.getsockname()} -> {s.getpeername()}")
        if delta > 0:
            print(f"  txverif: OK   {nic} tx_packets +{delta} during connect")
            return route_ok, True
        print(f"  txverif: BAD  no tx_packets increase on {nic} — traffic left another NIC")
        return route_ok, False
    except socket.timeout:
        print("  connect: FAIL timeout (5s) — SYN/SYN-ACK lost? check rp_filter / return route")
        return route_ok, False
    except OSError as e:
        print(f"  connect: FAIL {e}")
        if "unreachable" in str(e).lower():
            print(f"           -> {nic} has no route to {proxy_ip}; add a per-NIC gateway route")
        return route_ok, False
    finally:
        s.close()


def cmd_test(argv):
    use_dev = "--no-dev" not in argv
    argv = [a for a in argv if a != "--no-dev"]
    ip_map = local_ipv4_map()

    if argv and argv[0] == "--map":
        if len(argv) < 2:
            sys.exit("usage: sudo nic_diag.py test --map <pairfile> [--no-dev]")
        pairs = [(s, ip_map.get(s, ("?", 0))[0], p, port)
                 for s, p, port in load_pairs(argv[1])]
        mode = f"pair file {argv[1]}"
    else:
        if len(argv) < 2:
            sys.exit("usage: sudo nic_diag.py test <proxy1,proxy2,...> <port> [--no-dev] [localIp ...]\n"
                     "       sudo nic_diag.py test --map <pairfile> [--no-dev]")
        proxies = parse_proxies(argv[0])
        port = int(argv[1])
        srcs = argv[2:] if len(argv) > 2 else list(ip_map)
        pairs = [(s, ip_map.get(s, ("?", 0))[0], p, port) for s in srcs for p in proxies]
        mode = f"full matrix ({len(srcs)} IPs x {len(proxies)} proxies)"

    print(f"Mode: {mode}. SO_BINDTODEVICE: {'ON' if use_dev else 'OFF'}\n")

    routing_broken, failures = False, 0
    for src, nic, proxy_ip, port in pairs:
        print(f"=== {src} ({nic})  ->  {proxy_ip}:{port} ===")
        route_ok, conn_ok = test_one(src, nic, proxy_ip, port, use_dev)
        routing_broken |= not route_ok
        failures += 0 if conn_ok else 1
        print()

    print(f"Done. {failures}/{len(pairs)} pair(s) failed connect/verify.")
    if routing_broken:
        print("Route audit failed for one or more pairs — snapshot both hosts and run\n"
              "`nic_diag.py compare` to get the exact missing rules generated, or see\n"
              "`nic_diag.py notes`.")
    return 0 if failures == 0 and not routing_broken else 2


# ----------------------------------------------------------------------------

def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd, rest = sys.argv[1], sys.argv[2:]
    if cmd == "snapshot":
        return cmd_snapshot(rest)
    if cmd == "compare":
        return cmd_compare(rest)
    if cmd == "test":
        return cmd_test(rest)
    if cmd == "notes":
        print(NOTES)
        return 0
    print(f"unknown subcommand '{cmd}'\n")
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main())
