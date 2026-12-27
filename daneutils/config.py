"""Config file parsing for daneutils (one INI section per service)."""

import configparser
from dataclasses import dataclass
from typing import Dict, List, Optional

import dns.name

from daneutils.tlsa import TLSAType

DEFAULT_CONFIG = "/usr/local/etc/daneutils.conf"

KNOWN_KEYS = frozenset((
    "host", "port", "zone", "server", "tsig_keyfile", "tsig_keyname",
    "params", "ttl", "certs", "cacerts", "connect_address",
    "propagation_skip", "max_deletions", "propagation_timeout",
    "stale_after", "expiry_warn_days", "protocol",
))
REQUIRED_KEYS = ("host", "zone", "server", "params", "certs")
INT_DEFAULTS = {
    "port": 443,
    "ttl": 3600,
    "max_deletions": 3,
    "propagation_timeout": 300,
    "stale_after": 24,
    "expiry_warn_days": 14,
}


class ConfigError(Exception):
    """Invalid or unreadable configuration"""


def parse_params(text: str) -> List[TLSAType]:
    """Parse 'usage selector mtype' triples; drop duplicates, keep order."""
    words = text.split()
    if not words or len(words) % 3:
        raise ConfigError("params must be one or more 'usage selector "
                          "mtype' triples: %r" % text)
    try:
        nums = [int(w) for w in words]
    except ValueError:
        raise ConfigError("params must be integers: %r" % text)
    result = []  # type: List[TLSAType]
    for i in range(0, len(nums), 3):
        t = TLSAType(nums[i], nums[i + 1], nums[i + 2])
        if not (0 <= t.usage <= 3 and 0 <= t.selector <= 1
                and 0 <= t.mtype <= 2):
            raise ConfigError("params value out of range: %s" % str(t))
        if t not in result:
            result.append(t)
    return result


@dataclass
class ServiceConfig:
    label: str
    host: str
    port: int
    zone: dns.name.Name
    server: str
    tsig_keyfile: Optional[str]
    tsig_keyname: Optional[str]
    params: List[TLSAType]
    ttl: int
    certs: List[str]
    cacerts: List[str]
    connect_address: str
    propagation_skip: List[dns.name.Name]
    max_deletions: int
    propagation_timeout: int
    stale_after: int
    expiry_warn_days: int
    protocol: str

    @property
    def owner(self) -> dns.name.Name:
        return dns.name.from_text("_%d._tcp.%s." % (
            self.port, self.host.rstrip(".")))


def _name(text: str, what: str, label: str) -> dns.name.Name:
    try:
        return dns.name.from_text(text)
    except Exception as exc:
        raise ConfigError("[%s] bad %s %r: %s" % (label, what, text, exc))


def _build(label: str, v: Dict[str, str]) -> ServiceConfig:
    for key in REQUIRED_KEYS:
        if not v.get(key, "").strip():
            raise ConfigError("[%s] missing required key: %s" % (label, key))
    ints = {}
    for key, default in INT_DEFAULTS.items():
        text = v.get(key, "").strip()
        if not text:
            ints[key] = default
            continue
        try:
            ints[key] = int(text)
        except ValueError:
            raise ConfigError("[%s] %s must be an integer: %r"
                              % (label, key, text))
        if ints[key] < 0:
            raise ConfigError("[%s] %s must be >= 0" % (label, key))
    if not 1 <= ints["port"] <= 65535:
        raise ConfigError("[%s] port must be 1-65535" % label)
    protocol = v.get("protocol", "").strip() or "tls"
    if protocol != "tls":
        raise ConfigError("[%s] protocol must be 'tls'" % label)
    try:
        params = parse_params(v["params"])
    except ConfigError as exc:
        raise ConfigError("[%s] %s" % (label, exc))
    cacerts = v.get("cacerts", "").split()
    if not cacerts and any(p.usage in (0, 2) for p in params):
        raise ConfigError("[%s] cacerts is required when params has "
                          "usage 0 or 2" % label)
    host = v["host"].strip()
    cfg = ServiceConfig(
        label=label,
        host=host,
        port=ints["port"],
        zone=_name(v["zone"].strip(), "zone", label),
        server=v["server"].strip(),
        tsig_keyfile=v.get("tsig_keyfile", "").strip() or None,
        tsig_keyname=v.get("tsig_keyname", "").strip() or None,
        params=params,
        ttl=ints["ttl"],
        certs=v["certs"].split(),
        cacerts=cacerts,
        connect_address=v.get("connect_address", "").strip() or host,
        propagation_skip=[_name(n, "propagation_skip", label)
                          for n in v.get("propagation_skip", "").split()],
        max_deletions=ints["max_deletions"],
        propagation_timeout=ints["propagation_timeout"],
        stale_after=ints["stale_after"],
        expiry_warn_days=ints["expiry_warn_days"],
        protocol=protocol,
    )
    owner = _name("_%d._tcp.%s." % (cfg.port, host.rstrip(".")),
                  "host", label)
    if not owner.is_subdomain(cfg.zone):
        raise ConfigError("[%s] %s is not within zone %s"
                          % (label, owner, cfg.zone))
    return cfg


def load_config(path: str, overrides: Optional[Dict[str, str]] = None
                ) -> Dict[str, ServiceConfig]:
    """Read the config file; return services keyed by section label."""
    overrides = overrides or {}
    for key in overrides:
        if key not in KNOWN_KEYS:
            raise ConfigError("unknown option: %s" % key)
    parser = configparser.ConfigParser(interpolation=None)
    try:
        with open(path) as fobj:
            parser.read_file(fobj)
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError("cannot read %s: %s" % (path, exc))
    except configparser.Error as exc:
        raise ConfigError("cannot parse %s: %s" % (path, exc))
    for key in parser.defaults():
        if key not in KNOWN_KEYS:
            raise ConfigError("[DEFAULT] unknown key: %s" % key)
    if not parser.sections():
        raise ConfigError("%s: no service sections" % path)
    services = {}  # type: Dict[str, ServiceConfig]
    for label in parser.sections():
        values = dict(parser.items(label))
        for key in values:
            if key not in KNOWN_KEYS:
                raise ConfigError("[%s] unknown key: %s" % (label, key))
        values.update(overrides)
        services[label] = _build(label, values)
    return services
