"""Deterministic synthetic DNS datasets for tests and the Phase 7 benchmarks.

Only documentation-reserved data is produced:

* names under ``example.com``, ``example.net``, ``example.org``, ``test`` and ``internal.example``;
* IPv4 addresses in 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 10.0.0.0/8 and 172.16.0.0/12;
* IPv6 addresses in 2001:db8::/32.

The same ``seed``, ``records`` and ``zones`` always produce byte-identical output. Nothing here imports Django, so
the module is usable from plain pytest. Generated datasets are written to a scratch directory and never committed.

    python tests/fixtures/generate.py --seed 1 --records 100000 --zones 20 --out /tmp/claude-1000/dnsinv-bench/data

The mix of record types (share of the requested total, SOA and NS records of every zone included): A about 55 %,
AAAA 10 %, CNAME 15 % (a fifth of them point at another CNAME, so chains of two or more hops occur), PTR 12 % in
/24 reverse zones of the 10.0.0.0/8 range (a few without forward record, a few IP addresses with two PTR records),
the rest MX, TXT and SRV. About 7 % of the A record sets hold two or three records, 0.5 % are wildcards, 2 % of the
A records use the documentation ranges, and TTLs vary over six values.
"""

# ruff: noqa: S311  (a seeded pseudo-random generator for synthetic data, not for security)

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import random
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

__all__ = (
    "ALLOWED_NAME_SUFFIXES",
    "ALLOWED_NETWORKS",
    "Dataset",
    "Rec",
    "ZoneData",
    "check_reserved",
    "generate",
    "json_bytes",
    "mutate",
    "write_json",
    "write_zone_files",
)

ALLOWED_NAME_SUFFIXES = ("example.com", "example.net", "example.org", "test", "internal.example")
ALLOWED_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "2001:db8::/32",
    )
)
_DOC_V4 = ("192.0.2", "198.51.100", "203.0.113")
_TTLS = (60, 300, 600, 900, 3600, 86400)
_TTL_WEIGHTS = (3, 30, 10, 5, 40, 12)
GENERATED_AT = "2026-01-01T00:00:00+00:00"
SOURCE_SERVER = "dns1.internal.example"
VIEW_NAME = "default"
PTR_PER_REVERSE_ZONE = 254
_BASE_10 = int(ipaddress.ip_address("10.0.0.0"))
_BASE_172 = int(ipaddress.ip_address("172.16.0.0"))


@dataclass(frozen=True)
class Rec:
    """One record: absolute owner name (trailing dot), type mnemonic, TTL and presentation-format data."""

    name: str
    type: str
    ttl: int
    data: str


@dataclass
class ZoneData:
    name: str
    serial: int
    records: list[Rec] = field(default_factory=list)
    kind: str = "primary"
    reverse: bool = False


@dataclass
class Dataset:
    seed: int
    zones: list[ZoneData]
    # Distinct addresses of the A and AAAA records, in creation order (the NetBox-side generator uses them).
    addresses: list[str] = field(default_factory=list)
    next_host: int = 0

    @property
    def record_count(self) -> int:
        return sum(len(z.records) for z in self.zones)

    def iter_records(self) -> Iterator[tuple[ZoneData, Rec]]:
        for zone in self.zones:
            for rec in zone.records:
                yield zone, rec


def _v4_pool(index: int) -> str:
    """Sequential host addresses: 9 of 10 from 10.0.0.0/8, every tenth from 172.16.0.0/12 (never .0 or .255)."""
    if index % 10 == 9:
        n = index // 10
        return str(ipaddress.ip_address(_BASE_172 + (n // 254) * 256 + (n % 254) + 1))
    n = index - index // 10
    return str(ipaddress.ip_address(_BASE_10 + (n // 254) * 256 + (n % 254) + 1))


def _v6(index: int) -> str:
    return f"2001:db8:{(index >> 16) & 0xFFFF:x}:{index & 0xFFFF:x}::1"


def _reverse_zone(address: str) -> tuple[str, str]:
    """(reverse zone name, owner name) of an IPv4 address in a /24 reverse zone."""
    a, b, c, d = address.split(".")
    return f"{c}.{b}.{a}.in-addr.arpa.", f"{d}.{c}.{b}.{a}.in-addr.arpa."


class _Builder:
    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)
        self.fwd: list[ZoneData] = []
        self.rev: dict[str, ZoneData] = {}
        self.zone_a: list[list[str]] = []
        self.addresses: list[str] = []
        self.serial = 2026010100
        self.host = 0

    def ttl(self) -> int:
        return self.rng.choices(_TTLS, _TTL_WEIGHTS)[0]

    def add(self, zone: ZoneData, name: str, rtype: str, data: str, ttl: int | None = None) -> None:
        zone.records.append(Rec(name, rtype, self.ttl() if ttl is None else ttl, data))

    def apex(self, zone: ZoneData, ns_host: str) -> None:
        self.serial += 1
        zone.serial = self.serial
        soa = f"ns1.{ns_host} hostmaster.{ns_host} {zone.serial} 3600 900 604800 300"
        zone.records.append(Rec(zone.name, "SOA", 3600, soa))
        zone.records.append(Rec(zone.name, "NS", 3600, f"ns1.{ns_host}"))
        zone.records.append(Rec(zone.name, "NS", 3600, f"ns2.{ns_host}"))


def generate(seed: int = 1, records: int = 10_000, zones: int = 10) -> Dataset:  # noqa: PLR0912, PLR0915
    """Build a dataset of exactly ``records`` records in ``zones`` forward zones plus the derived reverse zones."""
    if zones < 1:
        raise ValueError("zones must be at least 1")
    n_ptr = round(records * 0.12)
    rev_estimate = math.ceil(n_ptr / PTR_PER_REVERSE_ZONE) if n_ptr else 0
    overhead = 3 * (zones + rev_estimate)
    if records < overhead + 20 * zones:
        raise ValueError(f"{records} records are too few for {zones} zones (at least {overhead + 20 * zones})")
    b = _Builder(seed)
    rng = b.rng

    suffixes = ALLOWED_NAME_SUFFIXES
    weights = [1 / (i + 1) ** 0.6 for i in range(zones)]  # skewed zone sizes: a few big zones, many small
    for i in range(zones):
        zone = ZoneData(name=f"z{i:04d}.{suffixes[i % len(suffixes)]}.", serial=0)
        b.apex(zone, zone.name)
        b.fwd.append(zone)
        b.zone_a.append([])

    n_aaaa = round(records * 0.10)
    n_cname = round(records * 0.15)
    n_rest = max(0, round(records * 0.08) - overhead)
    n_mx, n_txt = round(n_rest * 0.4), round(n_rest * 0.4)
    n_srv = n_rest - n_mx - n_txt
    n_a = records - overhead - n_aaaa - n_cname - n_ptr - n_mx - n_txt - n_srv

    def pick_zone() -> int:
        return rng.choices(range(zones), weights)[0]

    # -- A records ----------------------------------------------------------------------------------------
    made = 0
    seq = 0
    host_names: list[tuple[int, str]] = []
    while made < n_a:
        zi = pick_zone()
        wildcard = rng.random() < 0.005
        owner = f"*.app{seq:x}.{b.fwd[zi].name}" if wildcard else f"h{seq:x}.{b.fwd[zi].name}"
        seq += 1
        k = 1 if rng.random() > 0.07 else rng.choice((2, 3))
        k = min(k, n_a - made)
        ttl = b.ttl()
        used: set[str] = set()
        for _ in range(k):
            if rng.random() < 0.02:  # documentation ranges
                addr = f"{_DOC_V4[rng.randrange(3)]}.{rng.randrange(1, 255)}"
                if addr in used:
                    addr = _v4_pool(b.host)
                    b.host += 1
            else:
                addr = _v4_pool(b.host)
                b.host += 1
            used.add(addr)
            b.add(b.fwd[zi], owner, "A", addr, ttl)
            b.addresses.append(addr)
            made += 1
        if not wildcard:
            host_names.append((zi, owner))
            b.zone_a[zi].append(owner)

    # -- AAAA ---------------------------------------------------------------------------------------------
    for v6 in range(n_aaaa):
        if rng.random() < 0.7:  # dual stack: same owner as an A record set
            zi, owner = host_names[rng.randrange(len(host_names))]
        else:
            zi = pick_zone()
            owner = f"v6h{seq:x}.{b.fwd[zi].name}"
            seq += 1
        b.add(b.fwd[zi], owner, "AAAA", _v6(v6))
        b.addresses.append(_v6(v6))

    # -- CNAME (a fifth point at another CNAME) -----------------------------------------------------------
    cname_made: list[str] = []
    for i in range(n_cname):
        zi = pick_zone()
        owner = f"alias{i:x}.{b.fwd[zi].name}"
        if cname_made and rng.random() < 0.2:
            target = cname_made[rng.randrange(len(cname_made))]
        else:
            target = host_names[rng.randrange(len(host_names))][1]
        b.add(b.fwd[zi], owner, "CNAME", target)
        cname_made.append(owner)

    # -- PTR in /24 reverse zones of 10.0.0.0/8 (consecutive addresses, so zones fill up) --------------------
    name_of: dict[str, str] = {}
    for zone in b.fwd:
        for rec in zone.records:
            if rec.type == "A" and rec.data.startswith("10.") and rec.data not in name_of:
                name_of[rec.data] = rec.name
    candidates = [a for a in dict.fromkeys(b.addresses) if a in name_of]
    ptr_made = 0
    for addr in candidates:
        if ptr_made >= n_ptr:
            break
        if rng.random() < 0.04:  # a gap: no PTR for this address
            continue
        rz_name, owner = _reverse_zone(addr)
        rz = b.rev.get(rz_name)
        if rz is None:
            rz = ZoneData(name=rz_name, serial=0, reverse=True)
            b.apex(rz, "internal.example.")
            b.rev[rz_name] = rz
        target = name_of[addr] if rng.random() > 0.03 else f"gone{ptr_made:x}.example.com."
        b.add(rz, owner, "PTR", target)
        ptr_made += 1
        if ptr_made < n_ptr and rng.random() < 0.02:  # two names for one address
            second = host_names[rng.randrange(len(host_names))][1]
            if second != target:
                b.add(rz, owner, "PTR", second)
                ptr_made += 1

    # -- MX, TXT, SRV -------------------------------------------------------------------------------------
    for i in range(n_mx):
        zi, owner = host_names[rng.randrange(len(host_names))]
        b.add(b.fwd[zi], owner, "MX", f"{rng.choice((10, 20, 30))} mx{i:x}.{b.fwd[zi].name}")
    for i in range(n_txt):
        zi, owner = host_names[rng.randrange(len(host_names))]
        data = f'"v=spf1 ip4:{_DOC_V4[i % 3]}.0/24 -all"' if i % 10 == 0 else f'"owner=team{i % 97};ref={i:x}"'
        b.add(b.fwd[zi], owner, "TXT", data)
    srv_i = 0
    srv_made = 0
    while srv_made < n_srv:
        zi = pick_zone()
        hosts = b.zone_a[zi] or [b.fwd[zi].name]
        owner = f"_svc{srv_i:x}._tcp.{b.fwd[zi].name}"
        srv_i += 1
        for j in range(min(n_srv - srv_made, rng.choice((1, 2)))):
            port = rng.choice((389, 443, 636, 8443))
            b.add(b.fwd[zi], owner, "SRV", f"{10 * j} 5 {port} {hosts[rng.randrange(len(hosts))]}")
            srv_made += 1

    all_zones = [*b.fwd, *(b.rev[k] for k in sorted(b.rev))]
    ds = Dataset(seed=seed, zones=all_zones, next_host=b.host)
    # The reverse zone estimate can be off by a zone or two: top up or trim A records of the first zone so the total
    # is exactly the requested number.
    diff = records - ds.record_count
    zone0 = b.fwd[0]
    while diff > 0:
        zone0.records.append(Rec(f"fill{ds.next_host:x}.{zone0.name}", "A", 300, _v4_pool(ds.next_host)))
        ds.next_host += 1
        diff -= 1
    while diff < 0:
        for idx in range(len(zone0.records) - 1, -1, -1):
            if zone0.records[idx].type == "A":
                del zone0.records[idx]
                diff += 1
                break
        else:  # pragma: no cover
            raise RuntimeError("cannot trim dataset to the requested size")
    ds.addresses = list(dict.fromkeys(r.data for _, r in ds.iter_records() if r.type in ("A", "AAAA")))
    return ds


def mutate(dataset: Dataset, seed: int = 2, fraction: float = 0.01) -> Dataset:  # noqa: PLR0912
    """A copy with about ``fraction`` of the records changed: 40 % removed, 30 % added, 30 % with a new value.

    Only A, AAAA, TXT and CNAME records of forward zones are touched; the SOA serial of a touched zone increases by
    one. Deterministic for (dataset, seed, fraction). Untouched zones are shared, not copied.
    """
    rng = random.Random(seed)
    forward = [z for z in dataset.zones if not z.reverse]
    n_changes = max(3, round(dataset.record_count * fraction))
    n_remove, n_add = round(n_changes * 0.4), round(n_changes * 0.3)
    n_value = n_changes - n_remove - n_add
    touched: dict[int, list[Rec]] = {}
    candidates_idx = [zi for zi, z in enumerate(forward) if len(z.records) > 10]
    next_host = dataset.next_host
    changeable = ("A", "AAAA", "TXT", "CNAME")
    for kind, count in (("remove", n_remove), ("value", n_value), ("add", n_add)):
        for _ in range(count):
            zi = candidates_idx[rng.randrange(len(candidates_idx))]
            if zi not in touched:
                touched[zi] = list(forward[zi].records)
            recs = touched[zi]
            if kind == "add":
                recs.append(Rec(f"new{next_host:x}.{forward[zi].name}", "A", 300, _v4_pool(next_host)))
                next_host += 1
                continue
            idx = 0
            for _try in range(50):
                idx = rng.randrange(3, len(recs))
                if recs[idx].type in changeable:
                    break
            rec = recs[idx]
            if rec.type not in changeable:  # pragma: no cover - zones always contain such records
                continue
            if kind == "remove":
                del recs[idx]
            elif rec.type == "A":
                recs[idx] = Rec(rec.name, "A", rec.ttl, _v4_pool(next_host))
            elif rec.type == "AAAA":
                recs[idx] = Rec(rec.name, "AAAA", rec.ttl, _v6(900_000 + next_host))
            elif rec.type == "TXT":
                recs[idx] = Rec(rec.name, "TXT", rec.ttl, f'"owner=changed{next_host:x}"')
            else:  # CNAME: now points at the zone apex name
                recs[idx] = Rec(rec.name, "CNAME", rec.ttl, forward[zi].name)
            next_host += 1

    zones: list[ZoneData] = []
    index_of = {id(z): i for i, z in enumerate(forward)}
    for z in dataset.zones:
        found = index_of.get(id(z))
        if found is not None and found in touched:
            recs = touched[found]
            soa = recs[0]
            parts = soa.data.split(" ")
            parts[2] = str(int(parts[2]) + 1)
            recs[0] = Rec(soa.name, soa.type, soa.ttl, " ".join(parts))
            zones.append(ZoneData(z.name, z.serial + 1, recs, z.kind, z.reverse))
        else:
            zones.append(z)
    out = Dataset(seed=dataset.seed, zones=zones, next_host=next_host)
    out.addresses = list(dict.fromkeys(r.data for _, r in out.iter_records() if r.type in ("A", "AAAA")))
    return out


# -- reserved-data check ------------------------------------------------------------------------------------------
def _addr_allowed(text: str) -> bool:
    ip = ipaddress.ip_address(text)
    return any(ip in net for net in ALLOWED_NETWORKS if net.version == ip.version)


def _name_allowed(name: str) -> bool:
    n = name.lower().rstrip(".")
    if n.endswith(".in-addr.arpa"):
        octets = n[: -len(".in-addr.arpa")].split(".")[::-1]
        if not 1 <= len(octets) <= 4 or not all(o.isdigit() for o in octets):
            return False
        return _addr_allowed(".".join([*octets, *["0"] * (4 - len(octets))]))
    return any(n == s or n.endswith("." + s) for s in ALLOWED_NAME_SUFFIXES)


def _txt_ok(data: str) -> bool:
    for token in data.strip('"').split():
        if token.startswith("ip4:"):
            net = ipaddress.ip_network(token[4:])
            if not any(a.version == net.version and net.subnet_of(a) for a in ALLOWED_NETWORKS):  # type: ignore[arg-type]
                return False
    return True


def check_reserved(dataset: Dataset) -> list[str]:
    """Return a list of violations (empty when every name and address is documentation-reserved)."""
    problems: list[str] = []
    for zone, rec in dataset.iter_records():
        if not _name_allowed(zone.name):
            problems.append(f"zone {zone.name}")
        if not _name_allowed(rec.name):
            problems.append(f"owner {rec.name}")
        data = rec.data
        ok = True
        if rec.type in ("A", "AAAA"):
            ok = _addr_allowed(data)
        elif rec.type in ("CNAME", "PTR", "NS"):
            ok = _name_allowed(data)
        elif rec.type == "MX":
            ok = _name_allowed(data.split(" ", 1)[1])
        elif rec.type == "SRV":
            ok = _name_allowed(data.split(" ", 3)[3])
        elif rec.type == "SOA":
            ok = all(_name_allowed(p) for p in data.split(" ")[:2])
        elif rec.type == "TXT":
            ok = _txt_ok(data)
        else:
            ok = False
        if not ok:
            problems.append(f"{rec.type} data {data}")
    return problems


# -- output -------------------------------------------------------------------------------------------------------
def _json_chunks(dataset: Dataset) -> Iterator[str]:
    yield (
        '{"schema":"netbox-dns-inventory/v1","generated":'
        + json.dumps(GENERATED_AT)
        + ',"source":{"server":'
        + json.dumps(SOURCE_SERVER)
        + ',"provider":"synthetic"},"views":[{"name":'
        + json.dumps(VIEW_NAME)
        + ',"zones":['
    )
    for zi, zone in enumerate(dataset.zones):
        head = json.dumps({"name": zone.name, "serial": zone.serial, "kind": zone.kind})[:-1]
        yield ("," if zi else "") + head + ',"records":['
        yield ",".join(
            json.dumps({"name": r.name, "type": r.type, "ttl": r.ttl, "data": r.data}, separators=(",", ":"))
            for r in zone.records
        )
        yield "]}"
    yield "]}]}"


def json_bytes(dataset: Dataset) -> bytes:
    """The plugin JSON v1 document of the dataset (one view named ``default``, one zone object per zone)."""
    return "".join(_json_chunks(dataset)).encode("utf-8")


def write_json(dataset: Dataset, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for chunk in _json_chunks(dataset):
            fh.write(chunk)
    return path


def write_zone_files(dataset: Dataset, directory: Path) -> list[Path]:
    """One BIND zone file per zone (``<zone>.zone``)."""
    directory.mkdir(parents=True, exist_ok=True)
    paths = []
    for zone in dataset.zones:
        path = directory / f"{zone.name.rstrip('.')}.zone"
        lines = [f"$ORIGIN {zone.name}", "$TTL 3600"]
        lines += [f"{r.name} {r.ttl} IN {r.type} {r.data}" for r in zone.records]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        paths.append(path)
    return paths


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate a synthetic DNS dataset (reserved names and addresses).")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--records", type=int, default=10_000)
    parser.add_argument("--zones", type=int, default=10, help="number of forward zones (reverse zones are derived)")
    parser.add_argument("--out", type=Path, required=True, help="output directory (use a scratch directory)")
    parser.add_argument("--zone-files", action="store_true", help="also write BIND zone files")
    parser.add_argument("--changed", action="store_true", help="also write the 1 percent changed variant")
    args = parser.parse_args(list(argv) if argv is not None else None)
    ds = generate(args.seed, args.records, args.zones)
    path = write_json(ds, args.out / f"plugin-{args.records}-seed{args.seed}.json")
    print(f"{path}: {ds.record_count} records in {len(ds.zones)} zones")  # noqa: T201
    if args.changed:
        changed = mutate(ds, args.seed + 1)
        path = write_json(changed, args.out / f"plugin-{args.records}-seed{args.seed}-changed.json")
        print(f"{path}: {changed.record_count} records")  # noqa: T201
    if args.zone_files:
        write_zone_files(ds, args.out / "zones")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
