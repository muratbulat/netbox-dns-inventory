# Integration DNS servers (BIND 9, Knot DNS)

Local authoritative servers used by the AXFR provider integration tests. All zone data uses
documentation-reserved names and addresses only. TSIG secrets are generated on every start into `.run/`
(git-ignored) and are never committed.

```bash
tests/integration/dnsservers/up.sh      # generate keys, render configs, start containers
tests/integration/dnsservers/down.sh    # stop and remove containers
```

Set `DOCKER="sudo docker"` if your user is not in the `docker` group.

| Server | Address | Zones | TSIG keys |
| --- | --- | --- | --- |
| BIND 9.20 | `127.0.0.1:15353` (TCP/UDP) | view `internal`: `example.test`, `2.0.192.in-addr.arpa`, `8.b.d.0.1.0.0.2.ip6.arpa`; view `external`: `example.test` | `internal-key` selects the internal view, `external-key` the external view |
| Knot 3.4 | `127.0.0.1:15354` (TCP/UDP) | `example.net`, `100.51.198.in-addr.arpa` | `knot-key` |

`up.sh` writes `.run/env` with `DNSINV_IT_*` variables that the integration tests read.
