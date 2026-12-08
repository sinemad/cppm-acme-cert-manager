# DNS-PERSIST-01 (tracking — not usable yet)

## Status

**Current behavior in this tool is unchanged.** Every server still issues
and renews using DNS-01, exactly as before. This document and
`scripts/dns_persist01.py` exist to track an IETF-draft ACME challenge type
that may eventually let this tool avoid keeping a live DNS-API credential
around for renewals — but it isn't usable yet. Checked **2026-12-08** against
**draft -04**:

| Piece | State |
|---|---|
| Specification | [draft-ietf-acme-dns-persist](https://datatracker.ietf.org/doc/draft-ietf-acme-dns-persist/) -04, in Working Group Last Call. Not an RFC; no IESG review yet. |
| Let's Encrypt | Production support not confirmed. Boulder implements **-01**; the update to -03 ([PR #9174](https://github.com/letsencrypt/boulder/pull/9174), [issue #9127](https://github.com/letsencrypt/boulder/issues/9127)) is still in review, and -03 is already superseded. |
| ZeroSSL | No public statement found. |
| Lego (the client this tool uses) | Has `dns-persist-01` since v5.0.0 (`--dns-persist`), but v5.6.0 (pinned here) and v5.9.0 (latest) still write the **-01** record with a plain `accounturi`. No `accountdigest` support. |
| Other CAs | Google Trust Services reports production support for **-01** (plain `accounturi`). Not selectable in this tool today. |

So both ends have to move: a CA that accepts -04, and a Lego release that
produces it. The
[working-group HTML rendering](https://ietf-wg-acme.github.io/draft-ietf-acme-dns-persist/draft-ietf-acme-dns-persist.html)
tracks the latest text; **re-check it** rather than trusting this summary.

The record format has changed incompatibly twice, with the same challenge
name and no way to negotiate between them:

| Revisions | Account binding in the record |
|---|---|
| -00, -01 | `accounturi=<plain account URL>` |
| -02, -03 | `accounturi=<CA prefix>sha-256/<digest>` |
| -04 | `accountdigest=sha-256/<digest>` |

A -04 CA must reject any record containing `accounturi`. During a migration,
separate TXT records (one per format) can sit at the same name.

`scripts/dns_persist01.py`'s `_CA_CAPABLE` map tracks this per CA and starts
with everything `False`. Revisit it before building anything user-facing.

## What it actually is

Unlike DNS-01, which needs a fresh `_acme-challenge` TXT record for every
issuance, DNS-PERSIST-01 has the domain owner publish **one standing TXT
record** that the CA reuses for all future issuance and renewal of that
name — no further DNS writes needed afterward. The record lives at:

```
_validation-persist.<fqdn>.  IN TXT  "<issuer-domain>; accountdigest=sha-256/<digest>"
```

- `<issuer-domain>` — one of the CA's `issuerDomainNames`, matched exactly.
  The CA must advertise these in its ACME directory `meta`, so a client can
  learn them without creating an order.
- `accountdigest=` — a hash that binds the ACME account to the domain without
  publishing the account URL:

  ```
  digest = SHA-256(len(domain_name) || domain_name || account_key_JWK_thumbprint || account_URL)
  ```

  encoded as unpadded base64url.

  - `domain_name` is the FQDN the record is published under (lowercase,
    A-labels, no trailing dot), **not** the FQDN being requested for a cert.
    A client may instead use `*` for a value reusable across domains.
  - `account_key_JWK_thumbprint` is the ACME account key's RFC 7638
    thumbprint. Computing it isn't implemented yet.
  - `account_URL` is the plain ACME account URI.

  See `dns_persist01.compute_account_digest()` for the implementation.
- `policy=wildcard` (optional) — extends the record's authorization beyond
  the exact FQDN. See "Record sharing" below.
- `persistUntil=<unix-seconds>` (optional) — an expiry; the record must be
  refreshed before it passes or the CA stops honoring it.

Once DNS-01 stops being needed per-issuance, the thing worth protecting
shifts from "the DNS API credential" to "the ACME account private key" —
whoever holds that key can issue against the published record.

**Account key rollover:** CAs are not required to accept a digest made with a
previous account key, so changing the key can mean republishing every record.

## Where the plain account URI comes from (one input to the hash, not the final value)

Confirmed directly from the upstream `go-acme/lego` source
(`cmd/accounts_storage.go`, `cmd/account.go`, `registration/registar.go`),
not a guess: Lego already writes this to disk on every registration, at

```
<lego_path>/accounts/<ca-host>/<email>/account.json
```

```json
{
  "email": "user@example.com",
  "registration": {
    "body": { "...": "..." },
    "uri": "https://acme-v02.api.letsencrypt.org/acme/acct/1234567890"
  }
}
```

`dns_persist01.read_account_uri()` reads `.registration.uri` from that file.
It's a pure read with no side effects — safe to call any time an account
already exists, and returns `None` if one doesn't. Its result feeds into
`compute_account_digest()` as the `account_url` input; it must **not** be
published in the record itself.

Still missing: the account key's RFC 7638 JWK thumbprint, the other input
`compute_account_digest()` needs. Lego's `account.json` doesn't store it —
it would have to be computed from the account's private key file (the
`.key` PEM alongside `account.json`).

## Record sharing — one record can cover a whole zone

Confirmed against the draft -04 text ("Scope of `policy=wildcard`"):

- **Without `policy=wildcard`**, a record at `_validation-persist.<fqdn>`
  authorizes *only that exact FQDN*. Two servers on different hostnames in
  the same zone each need their own record.
- **With `policy=wildcard`**, a record published at a zone's apex (e.g.
  `_validation-persist.example.com`) can authorize the apex itself, any
  subdomain (`www.example.com`, `server.dept.example.com`), and matching
  wildcards (`*.example.com`, `*.dept.example.com`). The draft uses "MAY"
  here, so this depends on each CA actually implementing it that way.

Practical consequence for this tool: the natural unit for a persist record
is **(CA, ACME account, zone)**, not (server). Multiple servers in this tool
that issue for hosts under one zone could eventually share a single
apex record, rather than each needing their own — worth designing the
eventual servers.json schema around once this becomes buildable.

## What's intentionally not built yet

- No GUI/CLI toggle — there's nothing safe to turn on.
- No automatic publishing of the persist record to a DNS provider — the
  draft's whole point is that ongoing DNS write access isn't needed, so
  automating a one-time write isn't an obvious win; likely stays a manual,
  documented step for the admin even once this ships.
- No `_CA_ISSUER_DOMAIN` values — these must come from each CA's own
  documentation, not be inferred from their ACME directory URL.
- No RFC 7638 JWK-thumbprint computation from the account's private key —
  needed to actually compute `accountdigest`; not written yet since
  nothing can use it today.

## Related

- [RFC 8659](https://www.rfc-editor.org/info/rfc8659/) — the DNS CAA
  (Certification Authority Authorization) record. Not DNS-PERSIST-01 itself,
  but the natural companion: CAA governs which CAs are allowed to issue for
  a domain at all, independent of (and checked before) any DNS-01 or
  DNS-PERSIST-01 validation. Worth checking a domain's CAA record isn't
  blocking a CA before assuming a DNS-PERSIST-01 failure is about the
  persist record itself.

## Revisit when

A CA already selectable in this tool (`letsencrypt`, `zerossl`) publishes
confirmed production support for -04 or later **and** a Lego release writes
the matching record. At that point, bump the pinned Lego version, flip the relevant `_CA_CAPABLE` entry
in `scripts/dns_persist01.py` and design the actual user-facing feature
(likely: a per-zone "Set up DNS-PERSIST-01" flow in the GUI that shows the
exact record to publish, using `build_persist_txt_value()`).
