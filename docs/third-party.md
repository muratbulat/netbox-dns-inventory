# Third-party components

The plugin vendors one browser library. It is shipped inside the wheel, loaded from the plugin's own static files, and
never fetched from a CDN.

| Component | Version | Licence | Files | Used by |
| --- | --- | --- | --- | --- |
| [Cytoscape.js](https://js.cytoscape.org/) | 3.35.0 | MIT (Copyright 2016-2026, The Cytoscape Consortium) | `netbox_dns_inventory/static/netbox_dns_inventory/vendor/cytoscape/cytoscape.min.js`, `LICENSE` | [Topology view](topology.md) |

## Provenance and integrity

The files come unmodified from the official npm package `cytoscape@3.35.0` (`dist/cytoscape.min.js` and `LICENSE`).

| Item | Value |
| --- | --- |
| npm tarball integrity (from the registry metadata, verified against the downloaded tarball) | `sha512-sMvBIXiGMnhkCaWz2R06FwF/27MNlS+Tqvi17foO9UhnUg3XGZccKjxsvEqQFAQYMSSZmN5SxYzUYlQ0DOJJ3g==` |
| `cytoscape.min.js` SHA-256 | `71fa9ebec21a7ca2c40cff6aacc30d1f6464e363662ad4b2c197e1adc770cd94` |
| `LICENSE` SHA-256 (the npm file plus one trailing newline added by the repository's end-of-file hook; the npm file is `eb319c6e6f233607f71e8e2f450391751883cfc0eeb3ca7ef574c13d1d9c2203`) | `f7ebdc2a36c48b5413fe0b60f7a16b6163ff171d5bb35f27dfda432962dd4f49` |

Verify a copy of the repository:

```bash
sha256sum netbox_dns_inventory/static/netbox_dns_inventory/vendor/cytoscape/cytoscape.min.js
```

To update: `npm pack cytoscape@<version>` in an empty directory, compare the tarball's sha512 with
`npm view cytoscape@<version> dist.integrity`, copy only `dist/cytoscape.min.js` and `LICENSE`, update this page,
`THIRD_PARTY_NOTICES` and the changelog, and run the browser tests. The plugin uses no other JavaScript dependency.

The full notice is in `THIRD_PARTY_NOTICES` at the root of the repository and in the wheel next to the library.
