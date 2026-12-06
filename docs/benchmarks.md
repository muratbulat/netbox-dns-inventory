# Benchmarks

Every number on this page was **measured** by the benchmark suite in this repository, on the machine and versions
listed below, in one run per size. Nothing is estimated or extrapolated. Where something was not measured, it says so.

!!! warning "Not a sizing guide"
    The environment is a **WSL2 lab** (a Linux VM on a Windows laptop-class CPU, one PostgreSQL instance shared with
    other lab databases, default Linux scheduling, no tuning). The numbers show how the plugin scales with data
    volume on this machine. They do not predict absolute times on a production server, a different disk, or a
    different PostgreSQL configuration.

## What was measured

The harness runs the real code paths, one dataset size per process, in a fresh PostgreSQL test database
(`test_netbox_bench`, created and destroyed by Django's test runner; the lab database is never used):

| Phase | Code path |
| --- | --- |
| First full sync | `SyncEngine.run()` with the `file_import` provider reading a plugin JSON v1 document; correlation after sync switched off, so the sync is measured alone |
| Second sync, unchanged | the same document again (acceptance criterion A7 is asserted: zero `DNSRecordChange` rows, zero `ObjectChange` rows) |
| Third sync, about 1 % changed | a second document with 10,000 changes per 1,000,000 records: 40 % removed, 30 % added, 30 % with a new value |
| Unchanged sync with correlation and reports | the default production path: after each zone, correlation and both report groups |
| Sync back to the original, with correlation and reports | again about 1 % changes, default path |
| Correlation recompute | `correlation.recompute()` over all zones (reports after correlation switched off) |
| Unused and consistency reports | `reports.run.run_reports()` over all zones, each group on its own |
| Prune dry run | `retention.prune(dry_run=True)`, once with the current clock and once with the clock 500 days ahead (so the counted rows exist) |
| Read paths | the RRset list page (with the VIP column) through the Django test client, `resolve_rrset` and `names_for_object` for 100 random objects, the RRset detail page and the IP address DNS tab for the same random samples |

Per phase the harness records wall time (`time.perf_counter`), the number of SQL statements issued through Django's
cursor (`connection.execute_wrapper`; the bulk inserts into the staging table are counted separately), the time spent
inside the database driver, and the peak resident set size of the test process (the kernel's high-water mark, reset
before each phase by writing to `/proc/self/clear_refs`, after returning freed heap memory to the operating system).
Table sizes come from `pg_total_relation_size` (table plus indexes and TOAST) after the syncs.

The NetBox side of the dataset is created before the first sync by `tests/fixtures/netbox_side.py` (prefixes tagged
`local`, `dmz`, `test` and `dr`; IP address objects for about 70 % of the distinct DNS addresses, a small share of them
duplicated; virtual machines with two interfaces each, about 30 % of the IPv4 addresses assigned to an interface;
5 NAT pairs; 3 HAProxy load balancers with 6 VIPs and 18 members). Setup time is reported but is not plugin work.

### Dataset shape

`tests/fixtures/generate.py` produces the records deterministically from a seed (here seed 1; reserved names and
addresses only: `example.com`/`.net`/`.org`, `*.test`, `*.internal.example`, 192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24, 10.0.0.0/8, 172.16.0.0/12, 2001:db8::/32). The mix is about 55 % A, 10 % AAAA, 15 % CNAME (a fifth of
them pointing at another CNAME), 12 % PTR in /24 reverse zones, the rest MX, TXT and SRV, plus SOA and two NS records
per zone. About 7 % of the A record sets hold two or three records, 0.5 % are wildcards, and TTLs vary over six values.
Forward zone sizes are skewed (a few large zones, many small ones). The measured 1,000,000-record dataset has 549,970 A,
100,000 AAAA, 150,000 CNAME, 120,000 PTR, 31,372 MX, 31,372 TXT, 15,687 SRV, 1,066 NS and 533 SOA records. The sync
counts one record fewer per zone (the SOA lives on the zone), hence 999,466 stored records.

The number of forward zones is `max(10, records / 20,000)`; reverse zones follow from the PTR count.

| Dataset | 10,000 | 50,000 | 100,000 | 500,000 | 1,000,000 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Records | 10,000 | 50,000 | 100,000 | 500,000 | 1,000,000 |
| Forward zones | 10 | 10 | 10 | 25 | 50 |
| Reverse zones | 5 | 25 | 49 | 242 | 483 |
| Largest zone (records) | 2,034 | 9,898 | 19,791 | 61,604 | 87,609 |
| Smallest zone (records) | 211 | 13 | 110 | 21 | 47 |
| Distinct A/AAAA addresses | 6,494 | 32,323 | 64,457 | 320,375 | 639,808 |
| JSON document (MiB) | 1 | 4 | 8 | 41 | 83 |

## Environment

| | |
| --- | --- |
| Host | AMD Ryzen 9 9955HX3D, 16 cores / 32 threads (`nproc` 32), 24 GB RAM (`free -g`: 23 GB total, 8 GB swap) |
| Platform | WSL2 (Ubuntu 26.04.1, kernel version 6.18.58.1-microsoft-standard-WSL2) on Windows; ext4 virtual disk |
| PostgreSQL | 18.6 (Ubuntu build), `SELECT version()` in the test connection; same server as the lab database |
| PostgreSQL settings (`SHOW`) | `shared_buffers` 4GB, `work_mem` 16MB, `effective_cache_size` 12GB, `maintenance_work_mem` 512MB, `max_wal_size` 4GB, `synchronous_commit` on, `fsync` on, `autovacuum` on, `random_page_cost` 1.1, `max_parallel_workers_per_gather` 2. Not changed for the benchmark |
| Python / Django / NetBox | 3.14.4 / 6.1.3 / 4.7.6 |
| Plugin | 0.1.0, commit `4ae8844` (the numbers on this page describe that commit) |
| Other | Other NetBox plugins of the lab (`netbox_planning`, `netbox_vulnerabilities`, `netbox_ip_history`) were loaded. Redis databases 14/15 (isolated). The benchmark process was the only heavy job; nothing else was run during a measured phase |

## Results

Single run per cell; no repetition and no confidence intervals (the read paths repeat 3 times or use 100 samples, as
stated). Run-to-run variation was not measured.

### Wall time

| Wall time (seconds) | 10,000 | 50,000 | 100,000 | 500,000 | 1,000,000 |
| --- | ---: | ---: | ---: | ---: | ---: |
| First full sync (correlation off) | 3.63 | 17.5 | 38.4 | 203 | 431 |
| Second sync, unchanged (correlation off) | 3.65 | 19.2 | 24.6 | 117 | 220 |
| Third sync, about 1 % changed (correlation off) | 3.25 | 12.5 | 23.6 | 111 | 222 |
| Unchanged sync with correlation and reports after each zone | 4.57 | 16.0 | 29.6 | 163 | 373 |
| Sync back to the original (about 1 % changed), with correlation and reports | 3.79 | 16.4 | 30.7 | 171 | 430 |
| Correlation recompute, all zones (reports off) | 0.39 | 3.23 | 3.36 | 15.0 | 28.2 |
| Unused report, all zones | 0.56 | 3.42 | 5.03 | 41.4 | 118 |
| Consistency report, all zones | 0.14 | 0.66 | 1.25 | 7.71 | 19.4 |
| Prune dry run (retention periods, now) | 0.007 | 0.01 | 0.009 | 0.01 | 0.009 |
| Prune dry run (clock set 500 days ahead) | 0.005 | 0.01 | 0.01 | 0.05 | 0.10 |
| Setup: NetBox objects (prefixes, IPs, VMs, VIPs), not part of the plugin | 0.72 | 1.62 | 2.71 | 12.0 | 24.1 |

### SQL statements

| Statements issued through Django's cursor | 10,000 | 50,000 | 100,000 | 500,000 | 1,000,000 |
| --- | ---: | ---: | ---: | ---: | ---: |
| First full sync (correlation off) | 390 | 810 | 1,331 | 5,916 | 11,644 |
| Second sync, unchanged (correlation off) | 272 | 589 | 983 | 4,564 | 8,744 |
| Third sync, about 1 % changed (correlation off) | 340 | 663 | 1,062 | 4,594 | 9,142 |
| Unchanged sync with correlation and reports after each zone | 488 | 1,093 | 1,825 | 8,192 | 16,571 |
| Sync back to the original (about 1 % changed), with correlation and reports | 555 | 1,166 | 1,903 | 8,396 | 17,190 |
| Correlation recompute, all zones (reports off) | 114 | 241 | 387 | 1,683 | 3,350 |
| Unused report, all zones | 64 | 144 | 240 | 1,072 | 2,136 |
| Consistency report, all zones | 78 | 178 | 298 | 1,338 | 2,668 |
| Prune dry run (retention periods, now) | 4 | 4 | 4 | 4 | 4 |
| Prune dry run (clock set 500 days ahead) | 4 | 4 | 4 | 4 | 4 |
| Setup: NetBox objects (prefixes, IPs, VMs, VIPs), not part of the plugin | 413 | 417 | 422 | 460 | 508 |

The statement counts of the sync phases include the inserts into the staging table, which grow with the zone size by
design (one `INSERT` per 5,000 staged records, `staging_chunk_size`). Per zone, excluding those inserts:

| Per-zone statements, staging inserts excluded: median of the smallest / largest quarter of zones (min-max) | 10,000 | 50,000 | 100,000 | 500,000 | 1,000,000 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Sync unit, first full sync | 21 / 26 (21-26) | 20 / 25.5 (17-27) | 20 / 25.5 (17-28) | 20 / 21 (17-28) | 20 / 20 (17-28) |
| Sync unit, unchanged | 16 / 16 (16-16) | 15 / 16 (14-16) | 15 / 16 (14-16) | 16 / 16 (14-16) | 15 / 15 (14-16) |
| Sync unit, about 1 % changed | 16 / 23 (16-24) | 15 / 23 (14-24) | 15 / 23 (14-24) | 15 / 15 (14-26) | 15 / 15 (14-27) |
| Correlation of one zone | 6 / 8 (6-10) | 6 / 7.5 (5-10) | 6 / 7 (5-10) | 6 / 6 (5-10) | 6 / 6 (5-10) |
| Unused report of one zone | 4 / 4 (4-6) | 4 / 4 (4-6) | 4 / 4 (4-6) | 4 / 4 (4-6) | 4 / 4 (4-6) |
| Consistency report of one zone | 5 / 5 (5-6) | 5 / 5 (5-6) | 5 / 5 (5-6) | 5 / 5 (5-6) | 5 / 5 (5-6) |

### Peak memory

| Peak resident set size (MiB, high-water mark during the phase) | 10,000 | 50,000 | 100,000 | 500,000 | 1,000,000 |
| --- | ---: | ---: | ---: | ---: | ---: |
| First full sync (correlation off) | 591 | 672 | 703 | 1,077 | 1,494 |
| Second sync, unchanged (correlation off) | 563 | 620 | 605 | 957 | 1,387 |
| Third sync, about 1 % changed (correlation off) | 564 | 617 | 609 | 970 | 1,394 |
| Unchanged sync with correlation and reports after each zone | 586 | 664 | 687 | 1,055 | 1,500 |
| Sync back to the original (about 1 % changed), with correlation and reports | 585 | 664 | 691 | 1,066 | 1,505 |
| Correlation recompute, all zones (reports off) | 523 | 521 | 519 | 660 | 829 |
| Unused report, all zones | 552 | 610 | 643 | 872 | 1,039 |
| Consistency report, all zones | 523 | 524 | 526 | 718 | 882 |
| Prune dry run (retention periods, now) | 523 | 521 | 519 | 689 | 911 |
| Prune dry run (clock set 500 days ahead) | 523 | 521 | 519 | 689 | 911 |
| Setup: NetBox objects (prefixes, IPs, VMs, VIPs), not part of the plugin | 530 | 540 | 553 | 959 | 1,239 |

The test process also holds NetBox and Django (about 520 MiB before any data is touched in this process), so the small
sizes mostly show that baseline. The whole JSON document is parsed in memory by the `file_import` provider, which
dominates the first sync.

### Read paths

| Read path (median seconds; median statements) | 10,000 | 50,000 | 100,000 | 500,000 | 1,000,000 |
| --- | ---: | ---: | ---: | ---: | ---: |
| RRset list, page 1 (50 rows, VIP column) | 0.0518 s; 17 | 0.0612 s; 17 | 0.0662 s; 17 | 0.0971 s; 17 | 0.1431 s; 17 |
| RRset list, middle page | 0.0517 s; 17 | 0.0875 s; 17 | 0.1061 s; 17 | 0.2319 s; 17 | 0.419 s; 17 |
| RRset list, search `q=h1f` | 0.0368 s; 17 | 0.0551 s; 17 | 0.0511 s; 17 | 0.0762 s; 17 | 0.0982 s; 17 |
| RRset list, filter rrtype=CNAME | 0.0555 s; 22 | 0.0677 s; 20 | 0.078 s; 21 | 0.1371 s; 19 | 0.2284 s; 20 |
| `resolve_rrset`, 100 random RRsets (per call) | 0.0049 s; 7 | 0.005 s; 7 | 0.0053 s; 7 | 0.0051 s; 7 | 0.0052 s; 7 |
| RRset detail page, 100 random RRsets (per page) | 0.0284 s; 25 | 0.0318 s; 25 | 0.0306 s; 25 | 0.0282 s; 25 | 0.0337 s; 25 |
| `names_for_object`, 100 random IPs (per call) | 0.0085 s; 8 | 0.0079 s; 8 | 0.0081 s; 8 | 0.0088 s; 8 | 0.0079 s; 8 |
| IP address DNS tab, 100 random IPs (per page) | 0.0404 s; 31 | 0.046 s; 31 | 0.0453 s; 31 | 0.0405 s; 31 | 0.0467 s; 31 |

### Table sizes

| Table size on disk (MiB, data + indexes), after all syncs | 10,000 | 50,000 | 100,000 | 500,000 | 1,000,000 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `dnsrecord` | 5 | 23 | 42 | 189 | 379 |
| `dnsrrset` | 11 | 38 | 67 | 269 | 547 |
| `dnsrecordsighting` | 3 | 13 | 25 | 127 | 253 |
| `dnsrecordchange` | 4 | 21 | 42 | 212 | 423 |
| `ipassociation` | 3 | 12 | 24 | 121 | 244 |
| `dnsfinding` | 5 | 26 | 52 | 268 | 540 |
| `syncstagedrecord` | 14 | 49 | 69 | 74 | 47 |
| **All plugin tables** | 46 | 183 | 323 | 1,260 | 2,435 |
| **Whole test database** | 82 | 223 | 369 | 1,352 | 2,589 |

The synthetic NetBox data has mostly unassigned IP addresses, so the unused report raises a finding for most records
(`dnsfinding` has about 0.8 rows per record at 1,000,000 records: 800,230 findings). That inflates the finding table
and the report's write work compared with a well-maintained inventory.

## Observations

All ratios below are computed from the tables above (100 times more records from 10,000 to 1,000,000).

- **The sync scales linearly with the data.** The first full sync takes 3.63 s at 10,000 records and 431 s at
  1,000,000 (119 times for 100 times the data); seconds per 1,000 records of a sync unit are 0.49 / 0.27 (smallest /
  largest quarter of the zones) at 10,000 and 0.40 / 0.42 at 1,000,000, so large zones are not slower per record than
  small ones. The unchanged and the 1 % sync take about half of the first sync, because the work (parse, normalize,
  stage, compare) is the same but nothing is written.
- **Statements per zone are constant.** Excluding staging inserts, a sync unit issues 17 to 28 statements for the first
  sync, 14 to 16 when nothing changed, and 14 to 27 with 1 % changes, at every size and for every zone from 13 to
  87,609 records. Correlation issues 5 to 10 statements and each report group 4 to 6 per zone. The total statements
  grow only with the number of zones (and staging inserts).
- **A7 holds at every size.** The unchanged sync created 0 change rows and 0 `ObjectChange` rows at all five sizes.
- **Memory grows slowly.** Peak resident size of the first sync is 591 MiB at 10,000 and 1,494 MiB at 1,000,000, of
  which about 520 MiB is the NetBox baseline of the test process. Memory is dominated by the parsed JSON document, not
  by the database work.
- **The unused report is slightly super-linear.** 0.56 s at 10,000 and 118 s at 1,000,000 records (211 times for 100
  times the data). Seconds per 1,000 records for the largest quarter of the zones rise from 0.038 (largest zone 19,791
  records) to 0.053 (61,604) to 0.071 (87,609); the smallest zones pay a fixed cost per zone (0.50 s per 1,000 records
  at 1,000,000). The per-zone statement count stays at 4 to 6, so the growth is inside a statement. The cause was not
  investigated with `EXPLAIN` (see "Open issues").
- **Correlation and consistency scale linearly** (72 times and 139 times for 100 times the data).
- **List pages stay interactive.** The RRset list (page 1, 17 statements at every size) takes 0.05 s at 10,000 and 0.14
  s at 1,000,000 records; a middle page costs 0.42 s at 1,000,000 because of the `OFFSET` and the count. Single-object
  paths (`resolve_rrset`, `names_for_object`, detail page, IP DNS tab) do not depend on the data size: 7 / 8 / 25 / 31
  statements and the same median time at every size.
- **Pruning is cheap to evaluate.** The retention dry run issues 4 statements and takes 0.1 s or less at 1,000,000
  records.

### A performance bug found and fixed by this work

The first measurement series (plugin commit `6c0d567`, before the fix) showed the unused report growing much faster
than the data: 0.526 s at 10,000, 20.0 s at 50,000 and 79.6 s at 100,000 records, with a constant statement count. Timing
each zone separately showed one zone (3,601 records) taking 17.0 s while every other zone took under 0.3 s; after an
`ANALYZE` the same query took 0.047 s. `pg_stat_user_tables` showed that the association table had never been analyzed
(38,497 modified rows, no analyze), so the planner picked a nested loop that is quadratic in the zone size. The sync
already refreshed the statistics of the staging, record set, record and sighting tables; the correlation, which writes
the association table that the reports read, did not. `correlate_one_zone` now calls the existing
`refresh_statistics` helper for the association table (only when the estimate is far below the rows just written, so
small zones add no statement). Measured after the change at the same sizes: 3.42 s at 50,000 and 5.03 s at 100,000
records (the table above). A regression test pins the call and its order before the reports
(`PlannerStatisticsTest`).

### Open issues

- The unused report grows slightly faster than linearly (see above). A plan-level analysis (`EXPLAIN (ANALYZE,
  BUFFERS)` at 1,000,000 records) was not done; the harness can capture the slowest statements with
  `DNSINV_BENCH_EXPLAIN=1`. A candidate explanation, not verified, is the per-record correlated sub-queries of the
  query (`orphan_forward`, `orphan_ptr`, CNAME target lookups), whose index probes get deeper with table size.
- `ANALYZE` of the association table runs inside the zone's correlation transaction and holds its lock until commit.
  Concurrent correlation of several zones was not measured.
- Plan stability depends on statistics. The harness does not test a PostgreSQL configuration with a different
  `autovacuum` setting.

## Not measured

- Absolute capacity of a production server; any hardware other than the one above; any PostgreSQL version other than
  18.6 (the CI matrix also covers 15 and 17, but no benchmark ran there).
- Network providers: the dataset enters through the `file_import` provider, so AXFR and WinRM transfer times, retries
  and rate limits are not part of these numbers.
- Concurrency: one sync at a time; no parallel users on the read paths; no sync running while pages are viewed.
- Run-to-run variation; effects of the operating system cache state (the database was freshly created per size).
- REST and GraphQL list endpoints, exports, dashboard widgets, the topology view and metrics.
- Zone files and CSV imports (only plugin JSON was used), and DNSSEC data.
- Sources with several replicas, zone scopes and several views.

## Reproduce

The benchmark is opt-in and needs a NetBox checkout with the plugin's requirements in its virtual environment, a
PostgreSQL role that may create databases, and a test configuration module with an isolated Redis (the lab's own
test configuration is not part of the repository).

```bash
# 1. Run one size per process (a fresh test database each); results go to the output directory.
# The script writes a configuration module that extends DNSINV_BENCH_BASE_CONFIG (your test configuration with
# isolated Redis databases) and sets the database name to netbox_bench (Django uses test_netbox_bench).
DNSINV_BENCH_SIZES=10000,50000,100000,500000,1000000 \
DNSINV_BENCH_BASE_CONFIG=my_test_config DNSINV_BENCH_BASE_PATH=/path/to/directory-with-it \
DNSINV_BENCH_OUT=/tmp/dnsinv-bench NETBOX_ROOT=/opt/netbox \
make bench

# 2. Print the tables of this page from the results.
python tests/perf/render_tables.py /tmp/dnsinv-bench
```

`make bench` calls `tests/perf/run_bench.sh`, which runs
`manage.py test netbox_dns_inventory.tests.perf --noinput` with `DNSINV_BENCH=1` for each size. Set
`DNSINV_BENCH_SEED`, `DNSINV_BENCH_ZONES` (forward zones) and `DNSINV_BENCH_PHASE_TIMEOUT` (seconds per phase, default
5,400) as needed. A phase that fails or exceeds the limit stops that size; the results measured so far stay in
`results-<size>.json`. `DNSINV_BENCH_EXPLAIN=1` adds `EXPLAIN (ANALYZE, BUFFERS)` of statements slower than one
second. Without `DNSINV_BENCH=1` the benchmark test is skipped, so the normal test suite is unaffected.

The datasets alone (never committed; write them to a scratch directory):

```bash
python tests/fixtures/generate.py --seed 1 --records 100000 --zones 10 --out /tmp/dnsinv-data --changed --zone-files
```

All sizes (10,000, 50,000, 100,000, 500,000 and 1,000,000 records) completed; no phase failed or timed out. The
largest single phase took 431 s.
