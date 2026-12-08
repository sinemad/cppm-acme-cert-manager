"""Scaffolding for ACME DNS-PERSIST-01 (draft-ietf-acme-dns-persist).

DNS-PERSIST-01 is an IETF-draft ACME challenge type, not an invention of this
project. Instead of a fresh per-issuance TXT record (DNS-01's model), the
domain owner publishes one standing TXT record at `_validation-persist.<fqdn>`
that names the issuing CA and the ACME account authorized to use it. Once
published, no further DNS writes are needed for later issuance or renewal of
that FQDN -- the only credential that stays sensitive afterward is the ACME
account key, not DNS write access.

Written against draft -04. Status: the draft is not ratified, no CA this
project supports (see `_CA_CAPABLE` below) accepts the -04 record format, and
neither does Lego (through v5.9.0 it still writes the -01 `accounturi` form).
Nothing in this file is wired into issuance/renewal (see lego_provider.py) --
this is scaffolding so that work isn't starting from zero once a CA and Lego
both ship it. See docs/09-dns-persist-01-draft.md.

Record-sharing note: per the draft, a record published WITHOUT
`policy=wildcard` authorizes only the exact FQDN it's published under -- one
record per host. WITH `policy=wildcard`, a single record at a zone's apex
(e.g. `_validation-persist.example.com`) can authorize that apex, any of its
subdomains, and matching wildcards -- i.e. it can be shared across every
server in this tool that issues for a domain under that zone. That means the
natural unit for a persist record is (CA, ACME account, zone), not
(server) -- worth keeping in mind for the eventual servers.json schema, which
isn't designed yet.

The `accountdigest` TXT parameter is a hash keyed partly on the domain the
record is published under (see compute_account_digest), not the FQDN being
issued for, so the one-record-per-zone sharing model above still holds.

NOTE ON DRAFT CHURN: the record format has changed incompatibly twice:
plain `accounturi` (-00/-01), hashed `accounturi` with a CA-supplied prefix
(-02/-03), then `accountdigest` (-04). A -04 CA must reject any record that
contains `accounturi`. Re-check
https://ietf-wg-acme.github.io/draft-ietf-acme-dns-persist/draft-ietf-acme-dns-persist.html
(the continuously-updated "latest" rendering) before trusting anything in
this file against the current spec.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os

# Keyed by the acme_server values already used in cppm_acme_manager_servers.py
# / lego_provider.py's _ACME_SERVER_MAP. Flip an entry to True only once that
# CA has confirmed, documented production support for DNS-PERSIST-01 -- not
# on a forum claim. This is the single place that decision should be recorded.
_CA_CAPABLE: dict[str, bool] = {
    "letsencrypt":      False,  # production: not confirmed
    "letsencrypt_test": False,  # staging: no -04 support (Boulder source is on -01)
    "zerossl":          False,  # no public statement found
}

# The literal issuer-domain-name token each CA expects in the TXT record
# value (see build_persist_txt_value). Left unset until each CA publishes
# its own exact value for this -- do not guess it from the ACME directory
# URL, they are not guaranteed to match.
_CA_ISSUER_DOMAIN: dict[str, str | None] = {
    "letsencrypt":      None,
    "letsencrypt_test": None,
    "zerossl":          None,
}


def persist01_ca_capable(acme_server: str) -> bool:
    """True if `acme_server` has confirmed production DNS-PERSIST-01 support."""
    return _CA_CAPABLE.get(str(acme_server).strip(), False)


def read_account_uri(lego_path: str, acme_server_host: str, email: str) -> str | None:
    """Read the ACME account URI Lego already stores on disk, or None if no
    account has been registered yet for this (server, email).

    `acme_server_host` is the CA directory URL's host, with ':' and '/'
    replaced by '_' -- matching Lego's own `AccountsStorage` layout
    (go-acme/lego cmd/accounts_storage.go):

        <lego_path>/accounts/<acme_server_host>/<email>/account.json

    The URI lives at .registration.uri in that file (go-acme/lego
    cmd/account.go + registration/registar.go).

    NOTE: the plain URI this returns is one input to compute_account_digest
    (the `account_url` parameter). Don't publish it in the TXT record: -04
    has no `accounturi` parameter and requires CAs to reject records with one.
    """
    userid = email or "noemail@example.com"
    account_file = os.path.join(lego_path, "accounts", acme_server_host, userid, "account.json")
    try:
        with open(account_file, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    registration = data.get("registration") or {}
    return registration.get("uri") or None


def compute_account_digest(
    domain_name: str,
    account_key_thumbprint: str,
    account_url: str,
) -> str:
    """Build the `accountdigest` parameter value (draft -04):

        sha-256/<base64url digest, no padding>

    digest = SHA-256(len(domain_name) || domain_name || thumbprint || account_url)

    where `len(domain_name)` is a single length-prefix octet. "sha-256" is the
    only algorithm CAs are required to support, and the only one implemented.

    `domain_name` is the FQDN the `_validation-persist` record is published
    under -- e.g. a zone's apex when sharing one record across the zone via
    `policy=wildcard` -- NOT the FQDN being requested for a cert. It is
    normalized as the draft requires (ASCII lowercase, trailing dot removed);
    internationalized names must already be A-labels. Passing "*" gives a
    value that doesn't depend on any domain and can be reused across zones,
    at the cost of letting observers correlate those domains.

    `account_key_thumbprint` is the ACME account key's RFC 7638 SHA-256 JWK
    thumbprint (43 base64url characters). This is NOT present in Lego's
    account.json (see read_account_uri) -- computing it from the account's
    private key is not implemented here yet. A key rollover can invalidate
    published records, since CAs need not accept digests of prior keys.

    Raises ValueError (or UnicodeError, its subclass) on unusable input.
    """
    # bytes.lower() folds ASCII only; encoding first rejects non-ASCII names.
    domain_bytes = domain_name.encode("ascii").lower().removesuffix(b".")
    if not 1 <= len(domain_bytes) <= 253:
        raise ValueError("domain_name must be 1-253 octets")
    if len(account_key_thumbprint) != 43:
        raise ValueError("account_key_thumbprint must be 43 base64url characters")
    digest_input = (
        bytes([len(domain_bytes)]) + domain_bytes
        + account_key_thumbprint.encode("ascii")
        + account_url.encode("ascii")
    )
    digest = hashlib.sha256(digest_input).digest()
    b64 = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"sha-256/{b64}"


def build_persist_txt_value(
    issuer_domain: str,
    account_digest: str,
    wildcard: bool = False,
    persist_until: int | None = None,
) -> str:
    """Assemble a `_validation-persist` TXT record value (draft -04):

        <issuer-domain>; accountdigest=<digest>[; policy=wildcard][; persistUntil=<unix-seconds>]

    `issuer_domain` must be exactly one of the CA's `issuerDomainNames` (CAs
    compare it without case folding or trailing-dot removal).
    `account_digest` is the output of compute_account_digest().
    """
    parts = [issuer_domain, f"accountdigest={account_digest}"]
    if wildcard:
        parts.append("policy=wildcard")
    if persist_until is not None:
        if not 0 <= persist_until <= 2**63 - 1:
            raise ValueError("persist_until must be between 0 and 2^63-1")
        parts.append(f"persistUntil={persist_until}")
    return "; ".join(parts)
