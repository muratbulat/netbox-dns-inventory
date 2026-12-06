# Normalization library

`netbox_dns_inventory.normalize` turns DNS names and record data into stable, comparable values. It is pure Python on
dnspython, has no Django or NetBox imports, and never performs network I/O.

## Names

- Names are converted to IDNA 2008 A-labels and are always absolute (trailing dot). U-labels and A-labels are both
  accepted; `to_unicode()` returns the U-label form for display.
- `fqdn_ci()` is the comparison key: lower case, A-labels, absolute. `fqdn_rev()` reverses the labels
  (`www.example.com.` becomes `com.example.www`) for suffix searches.
- `is_wildcard()` is true when the first label is `*`. Wildcards are never expanded.
- Limits: 253 characters (255 wire octets) per name and 63 octets per label; violations raise `NameLengthError`.
  Empty input raises `InvalidNameError`; `.` is the root name.
- `ptr_owner_to_address()` derives an address only from complete reverse names: four decimal labels under
  `in-addr.arpa.` or 32 nibbles under `ip6.arpa.`. Partial names and RFC 2317 classless names return `None`, never a
  guessed address.

## Record data

`normalize_rdata(owner, rrtype, rdata_text, origin=None)` returns a frozen `NormalizedRdata`:

| Field | Meaning |
| --- | --- |
| `rrtype` | Type number |
| `rdata_text` | Presentation format with absolute, lower-cased names; TXT character-string boundaries are kept |
| `rdata_digest` | SHA-256 of the canonical wire form (`to_digestable()`); identical for names that differ only in case or trailing dot |
| `standard` | `False` for provider-specific types |
| `address`, `target_ci`, `port`, `priority` | Helper fields for the types that create relationships |

- Unknown types are kept in RFC 3597 form (`TYPEnnn`, `\# len hex`).
- WINS, WINS-R, ALIAS and ANAME are provider-specific and not wire types. They are stored with `standard=False`;
  whitespace is collapsed, and ALIAS/ANAME targets are lower-cased absolute names. Their digest covers a namespaced
  canonical byte string. WINS and WINS-R use the type numbers 65281 and 65282; ALIAS and ANAME use the internal
  markers 65400 and 65401, which never appear on the wire.
- CAA property tags are lower-cased and NAPTR flags upper-cased before hashing (both are case-insensitive).
- SVCB/HTTPS `ipv4hint` and `ipv6hint` keep their order: the address list is part of the RDATA and the RFC does not
  declare its order insignificant, so a reorder is reported as a change.
- Unquoted TXT data in CSV or JSON is split at whitespace into separate character-strings (`v=spf1 -all` becomes
  `"v=spf1" "-all"`). Producers should quote TXT data (`"v=spf1 -all"`) to keep one character-string.
- `to_unicode` returns the A-label form unchanged for a name whose `xn--` label is not valid punycode.
- Digest stability is protected by fixed hex vectors in `tests/unit/test_digest_vectors.py`.
- Malformed data raises `RdataError`. Error messages never contain the input, because TXT data may carry secrets.
- `is_rrtype_kept()` implements the DNSSEC policy: DNSKEY and DS are kept; RRSIG, NSEC, NSEC3 and NSEC3PARAM are dropped
  by default. Pass a set of types to change the drop list.

## RRset content hash

`rrset_content_hash(digests)` is SHA-256 over the sorted, de-duplicated, length-prefixed member digests. Order and
duplicates do not matter, and the TTL is never an input (a TTL change is recorded separately). An empty RRset has the
defined constant `EMPTY_RRSET_HASH`.
