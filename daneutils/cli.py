"""Command line entry points for daneutils."""

import argparse
import sys
from typing import List, Optional

from cryptography.exceptions import UnsupportedAlgorithm

from daneutils import EXIT_ERROR, EXIT_OK, __version__
from daneutils.tlsa import get_rdata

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


def main(argv: Optional[List[str]] = None) -> int:
    """daneutils command (placeholder until the subcommands exist)"""

    return tlsa_rdata_main(argv)
