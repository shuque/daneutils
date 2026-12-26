"""Command line entry points for daneutils."""

import argparse
import sys
from typing import Callable, Dict, List, Optional, TextIO

from cryptography.exceptions import UnsupportedAlgorithm

from daneutils import EXIT_ERROR, EXIT_OK, EXIT_REFUSED, __version__
from daneutils.cleanup import CleanupOptions, run_cleanup
from daneutils.config import (DEFAULT_CONFIG, ConfigError, ServiceConfig,
                              load_config)
from daneutils.dnsops import DNSClient, DNSError, DnspythonClient
from daneutils.publish import run_publish
from daneutils.served import fetch_served_cert
from daneutils.tlsa import get_rdata
from daneutils.tsigkey import KeyFileError, load_keyfile

TLSA_RDATA_DESCRIPTION = f"""\
Version {__version__}
Generate DNS TLSA record data from X.509 certificate and parameters."""


def process_arguments(argv: Optional[List[str]] = None) -> argparse.Namespace:
    """Process tlsa_rdata command line arguments"""

    parser = argparse.ArgumentParser(
        prog="tlsa_rdata",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=TLSA_RDATA_DESCRIPTION)
    parser.add_argument("-v", "--verbose", action="count", default=0,
                        help="increase output verbosity")
    parser.add_argument("filename",
                        help="X.509 certificate file in PEM format")
    parser.add_argument("usage", type=int,
                        choices=[0, 1, 2, 3],
                        help="TLSA usage field (0, 1, 2, or 3)")
    parser.add_argument("selector", type=int,
                        choices=[0, 1],
                        help="TLSA selector: 0 (full cert), 1 (publickey)")
    parser.add_argument("matchtype", metavar="matchingtype", type=int,
                        choices=[0, 1, 2],
                        help="TLSA matching type: 0 (full), 1 (sha256), "
                             "2 (sha512)")
    return parser.parse_args(argv)


def tlsa_rdata_main(argv: Optional[List[str]] = None) -> int:
    """tlsa_rdata command: print TLSA rdata for a certificate file"""

    args = process_arguments(argv)
    try:
        print(get_rdata(args.filename,
                        args.usage,
                        args.selector,
                        args.matchtype))
    except (OSError, ValueError, UnsupportedAlgorithm) as error:
        print("tlsa_rdata: {}: {}".format(args.filename, error),
              file=sys.stderr)
        return EXIT_ERROR
    return EXIT_OK


class _Parser(argparse.ArgumentParser):
    """ArgumentParser whose usage errors exit 1 (invalid input), not 2.

    Exit status 2 means a cleanup safeguard refused the change.
    """

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, "%s: error: %s\n" % (self.prog, message))


def _add_verbose(parser: argparse.ArgumentParser, dest: str) -> None:
    parser.add_argument("-v", "--verbose", dest=dest, action="store_true",
                        help="verbose output (cleanup analysis)")


def _overrides_parent() -> argparse.ArgumentParser:
    parent = argparse.ArgumentParser(add_help=False)
    group = parent.add_argument_group(
        "config overrides",
        "Applied to every selected service section. A shortcut option wins "
        "over a -o item for the same key.")
    group.add_argument("-o", dest="options", action="append", default=[],
                       metavar="KEY=VALUE",
                       help="override any config key (repeatable)")
    group.add_argument("--server", help="override 'server'")
    group.add_argument("--params", help="override 'params'")
    group.add_argument("--max-deletions", dest="max_deletions",
                       help="override 'max_deletions'")
    return parent


def build_parser() -> argparse.ArgumentParser:
    """Build the daneutils argument parser"""

    parser = _Parser(
        prog="daneutils",
        description="Version %s\nManage DANE TLSA records." % __version__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version",
                        version="daneutils %s" % __version__)
    parser.add_argument("-c", "--config", default=DEFAULT_CONFIG,
                        metavar="FILE",
                        help="config file (default: %(default)s)")
    _add_verbose(parser, "verbose")
    # subparsers are created with type(parser), so they also exit 1
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True

    rdata = sub.add_parser("rdata", help="print TLSA rdata for a certificate")
    rdata.add_argument("filename", help="X.509 certificate file in PEM format")
    rdata.add_argument("usage", type=int, choices=[0, 1, 2, 3],
                       help="TLSA usage field (0, 1, 2, or 3)")
    rdata.add_argument("selector", type=int, choices=[0, 1],
                       help="TLSA selector: 0 (full cert), 1 (publickey)")
    rdata.add_argument("matchtype", metavar="matchingtype", type=int,
                       choices=[0, 1, 2],
                       help="TLSA matching type: 0 (full), 1 (sha256), "
                            "2 (sha512)")

    parent = _overrides_parent()
    publish = sub.add_parser("publish", parents=[parent],
                             help="publish TLSA records for a certificate")
    publish.add_argument("label", metavar="LABEL",
                         help="service section in the config file")
    publish.add_argument("--cert", metavar="FILE",
                         help="certificate file to publish")
    publish.add_argument("--no-wait", dest="wait", action="store_false",
                         help="do not wait for propagation")
    # -v is accepted after the subcommand too; a separate dest keeps the
    # subcommand's default from overwriting a -v given before it
    _add_verbose(publish, "sub_verbose")

    cleanup = sub.add_parser("cleanup", parents=[parent],
                             help="remove stale TLSA records")
    cleanup.add_argument("labels", metavar="LABEL", nargs="*",
                         help="service sections (default: all)")
    cleanup.add_argument("--dry-run", action="store_true",
                         help="show what would be deleted")
    cleanup.add_argument("--delete-unmatched", action="store_true",
                         help="also delete records matching no certificate")
    cleanup.add_argument("--delete-unlisted", action="store_true",
                         help="also delete records of types not in params")
    _add_verbose(cleanup, "sub_verbose")
    return parser


def _default_client(cfg: ServiceConfig) -> DNSClient:
    key = None
    if cfg.tsig_keyfile:
        key = load_keyfile(cfg.tsig_keyfile, cfg.tsig_keyname)
    return DnspythonClient(cfg.server, key)


def _default_fetch(cfg: ServiceConfig):
    return fetch_served_cert(cfg.host, cfg.port, cfg.connect_address,
                             cfg.protocol)


def _error(message: str) -> int:
    print("daneutils: %s" % message, file=sys.stderr)
    return EXIT_ERROR


def _collect_overrides(args: argparse.Namespace) -> Dict[str, str]:
    overrides = {}  # type: Dict[str, str]
    for item in args.options:
        key, sep, value = item.partition("=")
        key = key.strip()
        if not sep or not key:
            raise ConfigError("malformed -o option (want KEY=VALUE): %s"
                              % item)
        overrides[key] = value
    for key in ("server", "params", "max_deletions"):
        value = getattr(args, key)
        if value is not None:
            overrides[key] = value
    return overrides


def main(argv: Optional[List[str]] = None,
         client_factory: Optional[Callable[[ServiceConfig], DNSClient]] = None,
         fetch: Optional[Callable] = None,
         out: Optional[TextIO] = None) -> int:
    """daneutils command: rdata, publish and cleanup subcommands"""

    args = build_parser().parse_args(argv)
    if out is None:
        out = sys.stdout
    if args.command == "rdata":
        try:
            print(get_rdata(args.filename, args.usage, args.selector,
                            args.matchtype), file=out)
        except (OSError, ValueError, UnsupportedAlgorithm) as error:
            return _error("%s: %s" % (args.filename, error))
        return EXIT_OK
    client_factory = client_factory or _default_client
    fetch = fetch or _default_fetch
    try:
        services = load_config(args.config, _collect_overrides(args))
    except ConfigError as exc:
        return _error(str(exc))
    labels = [args.label] if args.command == "publish" else (
        args.labels or list(services))
    for label in labels:
        if label not in services:
            return _error("unknown service label: %s" % label)

    if args.command == "publish":
        cfg = services[args.label]
        try:
            client = client_factory(cfg)
        except (KeyFileError, DNSError) as exc:
            return _error("%s: %s" % (cfg.label, exc))
        return run_publish(cfg, client, out, cert_arg=args.cert,
                           wait=args.wait)

    verbose = args.verbose or args.sub_verbose
    opts = CleanupOptions(dry_run=args.dry_run, verbose=verbose,
                          delete_unmatched=args.delete_unmatched,
                          delete_unlisted=args.delete_unlisted)
    results = []  # type: List[int]
    for label in labels:
        cfg = services[label]
        try:
            client = client_factory(cfg)
        except (KeyFileError, DNSError) as exc:
            results.append(_error("%s: %s" % (label, exc)))
            continue
        results.append(run_cleanup(cfg, client, fetch, opts, out))
    if EXIT_ERROR in results:
        return EXIT_ERROR
    if EXIT_REFUSED in results:
        return EXIT_REFUSED
    return EXIT_OK
