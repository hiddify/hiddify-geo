#!/usr/bin/env python3
"""Merge the reviewed ru-direct snapshot into the Russia region rule-sets.

geosite-ru gets ru-direct's domains, geoip-ru its networks (Russian services on
international domains and on addresses registered abroad, such as Yandex). Entries in
deny.txt are removed from both. Inputs and outputs are sing-box source rule-sets (JSON).

usage: build_ru.py GEOSITE_IN GEOIP_IN SNAPSHOT DENY GEOSITE_OUT GEOIP_OUT
"""
import ipaddress
import json
import sys


def entries(path):
    out = {}
    for rule in json.load(open(path))["rules"]:
        if rule.get("type", "default") != "default" or rule.get("invert"):
            sys.exit(f"{path}: only plain rules can be merged")
        for key, value in rule.items():
            if key == "type":
                continue
            out.setdefault(key, set()).update([value] if isinstance(value, str) else value)
    return out


def under(domain, parent):
    """Whether a domain_suffix entry parent covers domain; ".ru" covers only names below ru."""
    if parent.startswith("."):
        return domain.endswith(parent)
    return domain == parent or domain.endswith("." + parent)


def main(geosite_in, geoip_in, snapshot, deny, geosite_out, geoip_out):
    deny_domains, deny_nets = [], []
    for line in open(deny):
        item = line.split("#", 1)[0].strip().lower()
        if not item:
            continue
        try:
            deny_nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            deny_domains.append(item)

    extra = entries(snapshot)
    unknown = set(extra) - {"domain", "domain_suffix", "ip_cidr"}
    if unknown:
        sys.exit(f"{snapshot}: unexpected keys {sorted(unknown)}")

    site = entries(geosite_in)
    for key in ("domain", "domain_suffix"):
        site.setdefault(key, set()).update(d.lower() for d in extra.get(key, ()))
        site[key] = {d for d in site[key] if not any(under(d, x) for x in deny_domains)}
    for x in deny_domains:
        for parent in site["domain_suffix"]:
            if under(x, parent):
                sys.exit(f"deny {x} is still direct through the suffix {parent}")

    ip = entries(geoip_in)
    nets = [ipaddress.ip_network(c, strict=False) for c in ip.get("ip_cidr", ())]
    nets += [ipaddress.ip_network(c, strict=False) for c in extra.get("ip_cidr", ())]
    nets = [n for n in nets if not any(n.overlaps(x) for x in deny_nets if n.version == x.version)]
    merged = [str(n) for v in (4, 6) for n in ipaddress.collapse_addresses(n for n in nets if n.version == v)]

    # version 1 keeps the files readable by every app release
    rule = {k: sorted(v) for k, v in site.items() if v}
    json.dump({"version": 1, "rules": [rule]}, open(geosite_out, "w"), indent=1)
    json.dump({"version": 1, "rules": [{"ip_cidr": merged}]}, open(geoip_out, "w"), indent=1)
    print(f"geosite-ru: {sum(len(v) for v in rule.values())} entries, geoip-ru: {len(merged)} networks")


if __name__ == "__main__":
    if len(sys.argv) != 7:
        sys.exit(__doc__)
    main(*sys.argv[1:])
