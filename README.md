Program:	daneutils: DANE/TLSA tools
Version:	0.1.0
Author:		Shumon Huque <shuque@gmail.com>

daneutils is a small collection of tools for DANE (RFC 6698) TLSA
records. The `daneutils` command has three subcommands:

* `rdata`: compute TLSA record rdata from an X.509 certificate file
  (this is the former tlsa_rdata program, which is still installed as
  the `tlsa_rdata` command).
* `publish`: add the TLSA records for a newly issued certificate to DNS,
  using RFC 2136 dynamic updates (optionally signed with TSIG). Meant to
  be run from a certbot deploy hook. It never deletes anything.
* `cleanup`: remove TLSA records that are no longer needed, and warn
  about problems. Meant to be run periodically from cron. It is quiet
  when there is nothing to do, and it refuses to change anything if
  that could leave the served certificate without a matching record.

They are written to make it easier for services whose certificate (and
key) change at every renewal, so that every renewal needs a DANE record
update too. Version 0.1.0 is for TLS services such as HTTPS. SMTP/STARTTLS
is planned to be supported in the future (see DESIGN.md).

DESIGN.md describes the design, the rules and the reasoning.

Pre-requisites:

	Python 3.9 or later
	dnspython 2.7.0 or later   https://www.dnspython.org/
	cryptography 3.1 or later  https://cryptography.io/
	    Both are usually packaged by Linux distributions, e.g.
	    python3-dns and python3-cryptography

No external tools are needed: updates are sent directly by dnspython.

Installation:

    * With pip (installs the dependencies too, if needed):

        pip install .

      This installs the `daneutils` and `tlsa_rdata` commands.

    * System-wide, as root (certbot hooks and cron jobs run as root):

        python3 -m pip install --no-deps .

      --no-deps makes pip use the dnspython and cryptography already
      installed (e.g. from the distribution's packages), instead of
      fetching its own copies from PyPI. pip then does not check their
      versions, so check them against the list above first:

        python3 -m pip list | grep -i -E '^(dnspython|cryptography) '

      If they are missing or too old, leave out --no-deps. Long-term
      support distributions often package a dnspython older than
      2.7.0; pip then installs a newer one under /usr/local, which
      takes precedence and leaves the distribution's package alone.
      Even with --no-deps, pip needs to reach PyPI: it downloads
      setuptools (61 or later) into a temporary build environment.

      On RHEL, Fedora, Debian and Ubuntu, pip run as root installs
      under /usr/local, outside the distribution-managed tree, and the
      commands go in /usr/local/bin. On Debian 12 and Ubuntu 23.04 and
      later, pip also needs --break-system-packages to install into
      the system Python.

      The examples below run plain `daneutils`. Whether that works
      from cron or a certbot hook depends on the PATH they run with,
      which varies by system: /usr/local/bin is often not in cron's
      PATH (RHEL's /etc/crontab, for one, leaves it out). If in doubt,
      use the full path, /usr/local/bin/daneutils.

      Building in a checkout as root leaves root-owned build/ and
      *.egg-info directories in it. To avoid that, build a wheel as
      yourself and install that as root:

        python3 -m pip wheel --no-deps -w dist .
        python3 -m pip install --no-deps dist/daneutils-0.1.0-py3-none-any.whl

    * Or run from a checkout: `python3 -m daneutils ...`


tlsa_rdata / daneutils rdata
----------------------------

`tlsa_rdata <certfile> <usage> <selector> <matchingtype>` and
`daneutils rdata <certfile> <usage> <selector> <matchingtype>` are
equivalent. They print `<usage> <selector> <matchingtype> <hexdata>`
(lowercase hex). A bad or unreadable file gives a one-line error on
stderr and exit status 1.

Example runs:

    // Generate TLSA rdata from "server.crt" with parameters 3 0 1:

    $ tlsa_rdata server.crt 3 0 1
    3 0 1 7ef4bd014e9a4f302fc1ee74fb2d29718c5b0f4cb23b25b267a1d92f0410890b

    // If this certificate is to be used for the HTTPS server at
    // www.example.com, we just need to install the following DNS
    // record (into a signed DNS zone):

    _443._tcp.www.example.com. IN TLSA 3 0 1 7ef4bd014e9a4f302fc1ee74fb2d29718c5b0f4cb23b25b267a1d92f0410890b


Configuration
-------------

`publish` and `cleanup` read an INI file, by default
/usr/local/etc/daneutils.conf
(`-c FILE` selects another; it comes before the subcommand). There is
one section per service; the section name is the label you give on the
command line. `[DEFAULT]` supplies values shared by all sections.
Unknown keys are an error, so a misspelled key is not silently ignored.

    [DEFAULT]
    server = 127.0.0.1
    tsig_keyfile = /run/named/session.key

    [www]
    host = www.example.com
    port = 443
    zone = example.com
    ttl = 7200
    params = 3 1 1
    certs = /etc/letsencrypt/archive/www.example.com/cert*.pem
    cacerts = /etc/letsencrypt/archive/www.example.com/chain*.pem
    max_deletions = 3

Keys (R = required):

    host (R)             Service host name. The TLSA owner name is
                         _<port>._tcp.<host>. Also the TLS SNI name.
    port                 TCP port (1-65535). Default: 443.
    zone (R)             Zone to update. The owner name must be inside
                         it, or the command refuses to run.
    server (R)           Address or name of the (primary) server that
                         is read from and sent updates.
    tsig_keyfile         BIND key file (key "name" { algorithm ...;
                         secret "..."; };). Without it, updates are
                         sent unsigned.
    tsig_keyname         Selects a key if the file holds several.
    params (R)           Space-separated "usage selector matchingtype"
                         triples, e.g. "3 1 1" or "3 1 1 2 1 1".
                         Usage 0-3, selector 0-1, matching type 0-2.
                         These are the record types this service
                         manages.
    ttl                  TTL for a newly created RRset. Default: 3600.
    certs (R)            Space-separated glob(s) of end-entity
                         certificate files (PEM). Include the newest:
                         with certbot, use the archive/ directory, since
                         live/cert.pem links into it. Only the first
                         certificate in each file is used.
    cacerts              Glob(s) of CA certificate files (PEM, may hold
                         several certificates, like certbot's
                         chain*.pem). Required if params has usage 0
                         or 2; not read otherwise.
    connect_address      Where cleanup connects to fetch the served
                         certificate. Default: host.
    protocol             Only "tls" (the default) is supported.
    propagation_skip     Name servers (space-separated) to leave out of
                         the propagation check.
    max_deletions        Most records one cleanup run may delete.
                         Default: 3.
    propagation_timeout  Seconds publish waits for name servers.
                         Default: 300.
    stale_after          Hours after which a newer certificate that is
                         not being served triggers a warning.
                         Default: 24.
    expiry_warn_days     Warn if the served certificate expires within
                         this many days; 0 disables. Default: 14.

Integer values must be >= 0. Several of these can be overridden for one
run, on the publish and cleanup command lines (options go after the
subcommand): `--server`, `--params`, `--max-deletions`, and
`-o KEY=VALUE` (repeatable) for any key. A shortcut option wins over
`-o` for the same key.


daneutils publish LABEL
-----------------------

    daneutils [-c FILE] publish [-v] [--cert FILE] [--no-wait] LABEL

1. Chooses the certificate: `--cert FILE`; else
   `$RENEWED_LINEAGE/cert.pem` if that variable is set (certbot sets it
   in deploy hooks); else the newest of the configured `certs`
   (by notBefore, ties by later notAfter; never by file name). If
   `$RENEWED_LINEAGE` is set but is not one of this service's
   certificates (certbot runs a deploy hook for every lineage), it
   refuses with exit status 1 instead of publishing another site's key.
2. Computes one record per entry in `params`. Usage 1 and 3 use the
   end-entity certificate; usage 0 and 2 use the CA certificate in
   `cacerts` that issued it.
3. Reads the current TLSA RRset from `server` and adds, in one update,
   the records that are missing. Nothing is ever deleted. If the RRset
   exists, new records take its TTL (with a warning if that differs from
   `ttl`); otherwise `ttl` is used.
4. Reads the RRset back and checks the records are present.
5. Unless `--no-wait`, queries every name server of the zone directly
   until all serve the new records or `propagation_timeout` expires
   (polling every 10 seconds). Servers in `propagation_skip` are not
   checked.

Reads are made over TCP to `server` with RD=0 and must be authoritative.

Exit status:

    0   published (or already there), and confirmed on every checked
        name server (or --no-wait)
    1   error; the update did not happen or could not be verified
        (if the update's outcome is unknown, e.g. a timeout, the
        message says so: rerun publish)
    3   the update succeeded on `server`, but at the time limit some
        name servers were unreachable or still serving old data (a
        warning names them)

Warnings never change the exit status.

Example certbot deploy hook (/etc/letsencrypt/renewal-hooks/deploy/):

    #!/bin/sh
    # certbot runs every deploy hook for every renewed lineage.
    case "$RENEWED_LINEAGE" in */www.example.com) ;; *) exit 0;; esac
    # Exit 3 from publish: published, propagation unconfirmed.
    daneutils publish www || [ $? -eq 3 ] || exit 1
    # Reload the service 2 x TTL (7200 s) from now. Fixed unit name, so
    # a second schedule while one is pending just fails: that is fine.
    # --collect unloads the unit even if the reload fails, so a failed
    # reload doesn't block the name for the next renewal.
    systemd-run --unit=daneutils-httpd-reload --on-active=4h --collect \
        /usr/bin/systemctl reload httpd || true

(The essential lines are `daneutils publish www || [ $? -eq 3 ]` followed
by the `systemd-run` command; adjust the wrapper to taste. A failed
publish must not schedule the reload.) certbot runs the hooks in
renewal-hooks/deploy/ after renewing any certificate, so the `case` line
makes the hook do nothing for other lineages; without it, publish would
refuse (exit 1) on every other site's renewal. With several services,
add one `case` branch per lineage.

Why wait 2 x TTL: resolvers may hold the old RRset for up to one TTL.
Publishing the new record and only then switching the service to the new
key leaves no window in which clients with a cached RRset see a key they
cannot match. The service keeps serving the old certificate meanwhile,
and its record is still published. The second TTL is margin for slow
secondaries and in-flight queries.

Caveats: a reboot, or another reload during the wait (for example from
logrotate), makes the service pick up the new certificate early. That
risk is accepted. If publish fails, nothing is scheduled and the output
reaches the operator through certbot's own mail or logs; cleanup's
"served certificate is not the newest" warning is the backstop.


daneutils cleanup [LABEL ...]
-----------------------------

    daneutils [-c FILE] cleanup [-v] [--dry-run] [--delete-unmatched]
                                [--delete-unlisted] [LABEL ...]

With no labels, every section of the config file is processed. For each
service it loads the certificates, fetches the certificate the service
is serving now (TLS connect to `connect_address` on `port`, SNI `host`,
no verification, so it sees whatever is served), reads the TLSA RRset,
classifies each record, applies the safeguards, and only then deletes.

Keep/delete rules (each record falls in exactly one row):

    Record                                            Action
    ------------------------------------------------  --------------------
    In params, matches the served certificate         Keep
    In params, matches the newest certificate         Keep
    In params, matches a certificate still in date    Keep (backout copy)
    In params, matches only expired CA certificates,  Keep and report
      one of whose signatures could not be checked
    In params, matches only expired certificates      Delete
    In params, matches no known certificate           Report; delete only
                                                      with --delete-unmatched
    Type not in params                                Report; delete only
                                                      with --delete-unlisted

So the previous certificate's record stays until that certificate
expires, which keeps backing out possible.

Safeguards (any failure: nothing at all is changed, exit status 2):

* The served certificate must match at least one record of a type in
  `params`. If not, that is a live DANE outage: it is reported on every
  run until fixed. This check comes before any forced deletion, so
  `--delete-unlisted` cannot remove the last matching record.
* After the planned deletions, a record matching the served certificate
  must remain; and if one matched the newest certificate, one must
  still match it.
* The whole RRset is never deleted.
* No more than `max_deletions` records are deleted in one run; if more
  are planned the run is refused, with no partial deletes
  (`--max-deletions N` overrides).
* Deletions are by exact rdata, in one update with a prerequisite that
  the RRset is exactly what was read, so a concurrent change makes the
  update fail instead of deleting the wrong thing.
* If the served certificate cannot be fetched, or `certs` matches no
  files, it is an error (exit 1) and nothing is deleted.

After a deletion the RRset is read back and checked: the deletions
happened and a record matching the served certificate is still there.
Output shows the RRset before (a backout copy) and after.

`--dry-run` prints what would be deleted and changes nothing.

Warnings (printed, exit status unchanged):

* The newest certificate has no TLSA record ("run publish"); records
  matching only expired certificates can still be deleted.
* The served certificate is not the newest, and the newest was issued
  more than `stale_after` hours ago: a failed or missed reload.
* The served certificate expires within `expiry_warn_days`, or has
  already expired.
* Records that were reported but not deleted (unmatched or unlisted).
* A CA whose signature could not be checked. It does not count as the
  issuer of the served or newest certificate, and its records are kept,
  never deleted.

cleanup prints nothing and exits 0 when there is nothing to delete and
nothing to warn about, so under a "mail if there is output" wrapper it
only mails when something happened. `-v` (before or after the
subcommand) prints the analysis anyway.

If the delete update fails without a definite answer from the server
(e.g. a timeout), or the read-back after it fails, the outcome is
unknown and cleanup says so (exit 1); the "Before:" listing in the
output is the backout copy.

Exit status:

    0   success, including "nothing to do"
    1   error (bad command line or config, DNS failure, update refused
        by the server, unreadable certificates, served certificate not
        fetched)
    2   a safeguard refused the change; nothing was changed

With several labels, 1 wins over 2, which wins over 0.

Example cron entry (run daily; `mailoutput` stands for whatever wrapper
you use that mails the command's output when there is any):

    17 4 * * *  root  mailoutput daneutils cleanup

A note on usage 0 and 2 (CA) records: Python's ssl module exposes only
the served leaf certificate, not the chain. For these records "served"
means the served leaf was issued by that CA certificate (issuer name
matches and the signature verifies). Also, Let's Encrypt picks one of
several intermediates at random for each certificate, so a `2 x x`
record for one intermediate can stop matching at the next renewal. These
tools do not solve that; prefer usage 3 or 1 (or publish records for
every intermediate you may be issued).


Live test
---------

`tools/live_test.py` exercises publish and cleanup against a real
primary name server. WARNING: it sends real RFC 2136 updates, adding and
deleting TLSA records at `_<port>._tcp.<label>.<zone>`. That name must
not already have TLSA records (the script aborts without touching
anything if it does); use a throwaway label. It generates three
self-signed certificates and serves one from a local TLS server on
127.0.0.1.

    PYTHONPATH=. tools/live_test.py --zone example.com \
        --server 192.0.2.53 [--tsig-keyfile /path/to/key] \
        [--tsig-keyname NAME] [--label daneutils-test] [--port 44333]

(`--tsig-keyfile` is needed when the primary requires TSIG-signed
updates.)

Unit tests need no network (apart from a TLS server the tests start on
127.0.0.1):

    python3 -m unittest discover -s tests -t .

