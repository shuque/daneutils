# daneutils: design

This is the public design record for daneutils. It is kept current with
the code. See README.md for usage and the configuration reference.

## Intent

daneutils collects tools for DANE (RFC 6698) TLSA records:

* `rdata`: compute TLSA rdata from a certificate (the former
  tlsa_rdata program, also installed as `tlsa_rdata`).
* `publish`: add the TLSA records for a newly issued certificate to
  DNS. Run from a certbot deploy hook.
* `cleanup`: remove TLSA records that are no longer needed. Run
  periodically from cron, independently of certbot.

The motivating case is a service whose certificate key is regenerated at
every renewal (limiting the exposure of a key that may have been stolen
unnoticed). Every renewal is then a DANE key rollover, and two problems
recur each time:

* Old TLSA records pile up, because nothing removes them. They are
  often kept deliberately so a bad renewal can be backed out, but
  nothing ever decides when they are safe to drop.
* The rollover gap. If the service is reloaded with the new key right
  after the new record is added, DANE clients holding the cached old
  RRset see a key they cannot match, for up to one TTL.

Shorter certificate lifetimes make both more frequent. The tools are
general: any host, zone, port, TLSA parameters and update server.

## Goals

* Safe, unattended rollover: publish the new record before the new key
  is served; remove old records only once they are provably no longer
  needed.
* Keep the ability to back out to the previous certificate while it is
  still valid.
* Support any TLSA usage, selector and matching type; each deployment
  declares which types it publishes.
* Quiet when there is nothing to do, so cron with a mail-on-output
  wrapper only mails when something happened or needs attention.
* Python 3.9+, dnspython 2.7.0 or later, cryptography 3.1 or later. No
  BIND tools required.

## Non-goals (version 1)

* SMTP/STARTTLS. Version 1 is for TLS services such as HTTPS. SMTP is
  the main real-world use of DANE and the design leaves room for it (see
  "Room for SMTP").
* DNS provider APIs. Computing a change is separate from applying it,
  so a backend can be added later.
* Restarting or reloading services. That stays in the caller's hook.
* GSS-TSIG and SIG(0).
* Managing a next key generated ahead of time. Records that match no
  known certificate are left alone by default, so a hand-added record is
  safe, but the tool does not manage it.

## Anti-goals

These would make the tool a failure even if it otherwise worked:

* Deleting a record that matches the certificate currently served.
* Leaving a name with no record matching the served certificate.
* Deleting records because of a typo in the configured parameters.
* Sending mail every day when nothing changed.

## Approaches considered

1. **dnspython sends RFC 2136 updates directly, signed with TSIG**
   (chosen). Covers remote primaries (`server` plus a TSIG key file) and
   a local one (BIND's local session key is an ordinary key statement).
   No dependency on BIND tools; prerequisites and read-back verification
   are easy in-process.
2. Shell out to `nsupdate`. Reuses BIND's tooling, but needs it
   installed wherever the tool runs and makes prerequisites and error
   handling clumsy. Rejected.
3. Pluggable backends for provider APIs. Not needed now; approach 1 is
   structured so one can be added. Deferred.

Packaging: one package with shared library modules and thin command
front ends, rather than separate scripts that each duplicate
certificate, DNS and configuration code.

Settings: a config file with one section per service, plus command-line
overrides, rather than options only. `publish` and `cleanup` must agree
on settings for a name; reading them from one place stops them drifting
apart.

## Components

* `daneutils.cli`: argument parsing and dispatch. Command-line
  overrides are applied to every selected section.
* `daneutils.config`: INI parsing and validation (`configparser`).
  Unknown keys are errors.
* `daneutils.tlsa`: association data for a certificate and
  (usage, selector, matching type).
* `daneutils.certs`: certificate loading, newest-certificate selection,
  and the "issued by" check.
* `daneutils.tsigkey`: BIND key file parsing.
* `daneutils.dnsops`: reads, RFC 2136 update construction, and the DNS
  client interface (the real client uses TCP via dnspython; tests use a
  fake).
* `daneutils.served`: fetch the certificate a service is serving.
* `daneutils.rules`: pure keep/delete classification and safeguards
  (no network).
* `daneutils.publish`, `daneutils.cleanup`: the two workflows.

## Matching

For a record with usage/selector/matching type (u, s, m):

* Usage 1 and 3: association data is computed from each end-entity
  certificate in `certs` and from the served certificate. Only the first
  certificate in each `certs` file is treated as end-entity, so pointing
  `certs` at a chain file does not turn CA certificates into candidates.
* Usage 0 and 2: computed from each certificate in `cacerts` (files may
  hold several).
* A record matches when the computed bytes equal the record's data.

Python's `ssl` module exposes only the served leaf, not the chain. So
for usage 0/2 a CA record is "served" when the served leaf was issued by
that CA certificate: the issuer name equals the CA subject and the
signature verifies. cryptography's `verify_directly_issued_by` is used
when available (version 40 or later); otherwise the signature is
verified directly with the issuer's public key (RSA PKCS#1 v1.5, ECDSA,
Ed25519/Ed448). If the signature cannot be checked, a record is never
kept or deleted on the strength of a name match alone: the CA does not
count as the issuer (so the record does not satisfy the served or
newest safeguards), and a record that would otherwise be deleted as
expired is kept and reported instead. Every matching CA is checked, and
each one that could not be checked gets a warning.

Certificate dates are normalized to timezone-aware UTC so that
comparisons are correct across cryptography versions.

Let's Encrypt picks one of several intermediates at random per
certificate, so a `2 x x` record for one intermediate can stop matching
at the next renewal. The tools do not solve this; the README says so.

## publish

1. Choose the certificate: `--cert`, else `$RENEWED_LINEAGE/cert.pem`,
   else the newest configured certificate by notBefore (ties by later
   notAfter; never file name order). If `$RENEWED_LINEAGE` names a
   lineage that is not one of this service's `certs`, refuse (exit 1):
   certbot runs a deploy hook for every lineage, and the hook must not
   publish another site's key.
2. Check the owner name is inside `zone` before any update.
3. Compute one record per `params` entry.
4. Read the RRset from `server`; add the missing records in one update.
   If the RRset exists, added records use its TTL (with a warning if it
   differs from `ttl`), so adding never silently changes the RRset's
   TTL. If it does not exist, use `ttl`.
5. Read back and confirm.
6. Propagation check: get the zone's NS set from `server`, resolve the
   addresses, and query each directly (RD=0) until all serve the new
   records or `propagation_timeout` passes. `propagation_skip` excludes
   servers; `--no-wait` skips the step.

`publish` never deletes.

## cleanup

For each service: load `certs` (and `cacerts` when a usage 0/2 type is
configured); fetch the served certificate; read the RRset; classify
records; apply safeguards; delete in one update; read back and confirm;
print the RRset before and after.

### Keep/delete rules

Each record falls in exactly one class:

| Record | Action |
|---|---|
| Type in `params`, matches the served certificate | Keep |
| Type in `params`, matches the newest certificate | Keep |
| Type in `params`, matches a certificate still in date | Keep (backout copy) |
| Type in `params`, matches only expired CA certificates, one of whose signatures could not be checked | Keep and report |
| Type in `params`, matches only expired certificates | Delete |
| Type in `params`, matches no known certificate | Report; delete only with `--delete-unmatched` |
| Type not in `params` | Report; delete only with `--delete-unlisted` |

The backout window follows from the rules: the previous certificate is
in date for a long time after a renewal, so its record stays until it
expires. That is far longer than any TTL, so cleanup needs no TTL timing.

For usage 3, clients ignore certificate expiry, so a service can serve
an expired certificate and still validate. That is safe because the
served certificate's record is always kept.

### Safeguards

All are checked before any change; any failure means no change at all
(exit 2):

* The served certificate must match at least one record of a type in
  `params`; otherwise it is reported as a possible DANE outage, on every
  run. This check precedes any forced deletion, so `--delete-unlisted`
  cannot remove the last matching record.
* After the planned deletions, a record matching the served certificate
  must remain, and if a record matched the newest certificate before,
  one must still match it.
* Never delete the whole RRset; delete by exact rdata only.
* At most `max_deletions` deletions per run; otherwise refuse the whole
  run (no partial deletes).
* The update carries a prerequisite that the RRset is exactly what was
  read (RFC 2136 value-dependent "RRset exists"), so a concurrent change
  fails the update rather than deleting the wrong thing.
* `--dry-run` prints the plan and changes nothing.
* If the served certificate cannot be fetched, `certs` matches no files,
  or a certificate cannot be read: error, nothing deleted. An empty
  `certs` glob is never read as "no known certificates, so everything is
  unmatched".
* If the RRset does not exist, the served certificate has no matching
  record: refuse (exit 2).

### Monitoring warnings

Printed without changing anything or the exit status:

* The newest certificate has no record ("run publish"). Records
  matching only expired certificates may still be deleted, since that
  cannot affect the newest or served certificate.
* The served certificate is not the newest and the newest was issued
  more than `stale_after` hours ago: a failed or missed reload (certbot
  will not rerun its hook until the next renewal).
* The served certificate expires within `expiry_warn_days`, or has
  already expired (0 disables).
* Records reported but not deleted.
* A CA signature that could not be checked.

cleanup is silent (no output, exit 0) when nothing was deleted and there
is nothing to warn about; `-v` prints the analysis anyway.

## Exit status

* 0: success, including "nothing to do".
* 1: error: bad config, DNS failure, TSIG rejection, unreadable
  certificates, update refused by the server, update outcome unknown
  (e.g. a timeout; the message says so), served certificate not
  fetched. Command line usage errors exit 1 too, not argparse's usual
  2, since 2 means a safeguard refusal (`tlsa_rdata` keeps argparse's 2).
* 2: a safeguard refused the change; nothing was changed.
* 3 (`publish` only): published, but propagation not confirmed.

Warnings alone never change the exit status. When cleanup processes
several services, 1 takes precedence over 2.

## DNS details

* Reads go to `server` over TCP with RD=0 and the answer must be
  authoritative (AA set), otherwise it is an error. Never via a
  resolver.
* TSIG key files use BIND `key "name" { algorithm ...; secret "..."; };`
  statements; the algorithms dnspython supports are accepted. Without a
  key file, updates are sent unsigned (for servers that authorize by
  address).
* The propagation check queries each name server address directly
  (RD=0); NS names are resolved with the system resolver.

## Room for SMTP

Version 1 does not implement it, but:

* Fetching the served certificate is one function selected by a
  `protocol` setting. Only `tls` exists; `smtp` (STARTTLS) can be added
  without other changes.
* Certificates come from file globs, not certbot-specific paths, so a
  non-certbot certificate is just a file.
* Sections are labels, not host names, so one host can have several
  services (e.g. ports 443 and 25).
* The TLSA owner name is computed from `port` and `_tcp`.

## The caller's hook

The deploy hook is the caller's, not part of the package; the README
gives an example. The reload is scheduled 2 x TTL after `publish`, since
resolvers may hold the old RRset for one TTL and the rest is margin. A
failed publish must not schedule the reload. A reboot or an unrelated
reload during the wait picks up the new certificate early; this is an
accepted, documented risk. cleanup's "served certificate is not the
newest" warning is the backstop.

## Testing

* Offline unit tests (unittest): association data for every
  selector/matching type pair, record matching on the end-entity path
  (usage 3) and the CA path (usage 2; usage 1 and 0 share these code
  paths), keep/delete classification, every safeguard, config parsing
  and validation, TSIG key file parsing,
  using certificates generated in the tests (RSA, EC, Ed25519; expired
  and in date; a small CA) and a fake DNS layer. The only network used
  is a TLS server the tests start on 127.0.0.1.
* `tools/live_test.py`: an end-to-end test against a real primary,
  using a scratch TLSA name that is removed afterwards. It sends real
  updates and is run deliberately, never from the unit test suite.
