# Installation

## Requirements

| Component | Requirement |
| --- | --- |
| NetBox | 4.7.0 to 4.7.99 (the plugin refuses to load on other versions; see [COMPATIBILITY.md](https://github.com/muratbulat/netbox-dns-inventory/blob/main/COMPATIBILITY.md)) |
| Python | 3.12 or later (the interpreter NetBox runs on) |
| PostgreSQL | 15 or later, with the `pg_trgm` extension (part of the `postgresql-contrib` package on some distributions) |
| Redis and RQ workers | as for NetBox: sync, correlation, report and housekeeping run as background jobs |
| Optional | `pypsrp` for the Windows DNS provider (extra `windows`), system Kerberos libraries for Kerberos authentication |

The database role NetBox uses must be allowed to create the `pg_trgm` extension, because the first migration runs
`CREATE EXTENSION IF NOT EXISTS pg_trgm`. If your policy does not allow that, an administrator creates it beforehand in
the NetBox database (`CREATE EXTENSION IF NOT EXISTS pg_trgm;`). The extension is never dropped when migrations are
reversed.

## Install the package

Install from [PyPI](https://pypi.org/project/netbox-dns-inventory/) into the virtual environment NetBox runs in.
The current release is a release candidate, so `pip` needs `--pre` (without it, pip installs only stable releases and
finds none yet):

```bash
source /opt/netbox/venv/bin/activate
pip install --pre netbox-dns-inventory
# with the Windows DNS provider (installs pypsrp):
pip install --pre "netbox-dns-inventory[windows]"
```

Once a stable release is published, install it without `--pre`:

```bash
pip install netbox-dns-inventory
pip install "netbox-dns-inventory[windows]"
```

To pin an exact version, name it: `pip install "netbox-dns-inventory==1.0.0rc1"` (a pinned pre-release needs no
`--pre`). For hosts without access to PyPI, download the wheel from PyPI or from the GitHub release (its SHA-256 is in
the release's `SHA256SUMS`) and install the file: `pip install ./netbox_dns_inventory-<version>-py3-none-any.whl`.

The `windows` extra installs `pypsrp`. Kerberos authentication additionally needs the system libraries (`krb5-user`,
`libkrb5-dev` and a compiler) and `pip install 'pyspnego[kerberos]'`; NTLM works without them.

To keep the plugin installed across NetBox upgrades, add it to NetBox's `local_requirements.txt`, which NetBox's
`upgrade.sh` installs, for example `netbox-dns-inventory[windows]==1.0.0rc1` (pin the version so a NetBox upgrade does
not also upgrade the plugin).

## Configure NetBox

In `configuration.py` (use only the settings you need; every setting is described in
[Configuration](configuration.md)):

```python
PLUGINS = ["netbox_dns_inventory"]

PLUGINS_CONFIG = {
    "netbox_dns_inventory": {
        # DNS servers the NetBox workers may contact. Empty denies every target.
        "allowed_targets": ["ns1.internal.example", "198.51.100.0/28"],
        "allowed_target_suffixes": ["internal.example"],
        # Where secret references may point (see Secrets).
        "secret_env_prefix": "DNSINV_",
        "secret_dirs": ["/etc/netbox-dns-inventory/secrets"],
        # Directory from which file imports may read by path (uploads always work).
        "import_roots": ["/var/lib/netbox-dns-inventory/imports"],
    },
}
```

## Migrate, collect static files, restart

```bash
cd /opt/netbox/netbox
python3 manage.py migrate
python3 manage.py collectstatic --no-input
sudo systemctl restart netbox netbox-rq
```

Migrations `0001` to `0004` create the tables and the `pg_trgm` extension ([Upgrading](upgrading.md)). Back up the
database first on a production instance.

## Workers

Synchronization, correlation, reports and housekeeping are NetBox background jobs: make sure at least one RQ worker
runs (`netbox-rq` in the standard installation). Scheduled jobs are registered at start-up, so restart the services
after changing `correlation_interval`, `reports_interval`, `prune_interval` or `digest_enabled`. See
[Operations](operations.md#scheduling).

## First source: AXFR

1. On the DNS server create a transfer key and allow the NetBox worker to transfer one zone with it
   ([AXFR provider](providers/axfr.md#server-setup)).
2. Export the key secret as an environment variable of the NetBox services, with the configured prefix, for example
   in the systemd unit environment: `DNSINV_TRANSFER_KEY=<base64 secret>`.
3. In NetBox create a **DNS view** (**DNS Inventory > DNS Views**), for example `default`, and a **DNS zone**
   `example.test.` in that view.
4. Create a **DNS source**: provider `axfr`, DNS view `default`, secret reference `env:DNSINV_TRANSFER_KEY`,
   configuration (the field is `config` in the REST API):

   ```json
   {
     "servers": [{"host": "ns1.internal.example", "port": 53}],
     "zones": ["example.test."],
     "tsig_key_name": "transfer-key.example.test.",
     "tsig_algorithm": "hmac-sha256"
   }
   ```

   The configuration and the secret reference are checked when the source is saved.
5. Open the source and use **Dry run**: the run shows what would be added and changes nothing. Then **Sync now**.
6. Open the run: the status is `ok`, the counters show the records, and the zone has record sets and records.

## First source: file import

For servers that cannot be reached (or the [Windows exporter](providers/windows-dns.md#offline-alternative)):

1. Create the view and the zone as above, then a DNS source with provider `file_import` and configuration
   `{"format": "zone", "origin": "example.test."}` (`format` is `zone`, `json` or `csv`).
   The snapshot of a primary or secondary zone must contain an SOA record: the default `require_soa = True`
   rejects it otherwise (the run fails with `missing_soa` and nothing is reconciled). Test files need an SOA and NS
   record; set `require_soa` to `False` only for partial data ([Configuration](configuration.md)).
2. Import the file from a shell on the NetBox host. The command reads the file itself and passes the content to the
   job, so the file does not have to be inside `import_roots` (that setting only matters for sources whose
   configuration names a `path`):

   ```bash
   cd /opt/netbox/netbox
   python3 manage.py dnsinv_import my-file-source /tmp/example.test.zone --dry-run --inline
   python3 manage.py dnsinv_import my-file-source /tmp/example.test.zone --wait
   ```

   See [File import](providers/file-import.md).

## Verify the installation

1. **DNS Inventory** appears in the NetBox menu and `/plugins/dns-inventory/` loads.
2. `python3 manage.py showmigrations netbox_dns_inventory` lists `0001` to `0004` as applied.
3. `python3 manage.py check` reports no issues (it fails if the NetBox version is outside 4.7.x).
4. A dry run of a source finishes with status `ok`; **System > Background Tasks** shows the job.
5. With a version 2 token (`nbt_<key>.<token>`, which needs `API_TOKEN_PEPPERS` in NetBox's `configuration.py`),
   `curl -H "Authorization: Bearer $NETBOX_TOKEN" https://netbox.example.com/api/plugins/dns-inventory/sources/`
   returns the sources ([REST API](api.md)).
6. Turkish: the compiled catalog is part of the package (no `compilemessages` step is needed for the plugin); set the
   interface language to Turkish in the user preferences.

## Trying the plugin without a web server

For a local evaluation (not for production) `manage.py runserver 127.0.0.1:8000 --insecure` serves the application
and its static files, including the vendored Cytoscape library of the topology tab, with `DEBUG = False`. Without
`--insecure`, `runserver` serves no static files when `DEBUG` is off; a production installation serves the output of
`collectstatic` through the web server, as for NetBox itself. Start a worker with
`manage.py rqworker high default low`; imports, syncs, correlation and reports run in it.
