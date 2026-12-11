#!/usr/bin/env python3
"""Build the canonical DKBOX Happ/Incy routing profile and deeplink."""

from __future__ import annotations

import argparse
import base64
import json
import pathlib
import time
from deployment_routing import routing_policy


DIRECT_SITES = routing_policy()['DIRECT_SITES']
DIRECT_IP = routing_policy()['DIRECT_IP']
PROXY_SITES = [
    "geosite:youtube", "geosite:google", "geosite:telegram", "geosite:discord",
    "geosite:meta", "geosite:twitter", "geosite:openai", "geosite:github",
    "geosite:netflix", "geosite:spotify",
]
PROXY_IP = ["geoip:telegram", "geoip:google", "geoip:twitter", "geoip:netflix", "geoip:facebook"]
BLOCK_SITES = ["geosite:win-spy", "geosite:category-ads", "geosite:category-ads-all"]


def profile(subscription_domain: str, updated: int | None = None, own_zones=None) -> dict:
    base = f"https://{subscription_domain}/geo"
    import re
    zones=list(dict.fromkeys(own_zones if own_zones is not None else [subscription_domain]))
    if not zones or any(not isinstance(z,str) or not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?',z) or '..' in z for z in zones):raise ValueError('Valid own-domain zones are required')
    if not any(subscription_domain==z or subscription_domain.endswith('.'+z) for z in zones):raise ValueError('Subscription host outside configured own zones')
    direct_sites=DIRECT_SITES[:2]+['domain:'+z for z in zones]+DIRECT_SITES[2:]
    return {
        "Name": "DKBOX RU direct • public geodata",
        "GlobalProxy": "true",
        "RemoteDNSType": "DoH",
        "RemoteDNSDomain": "https://1.1.1.1/dns-query",
        "RemoteDNSIP": "1.1.1.1",
        "DomesticDNSType": "DoH",
        "DomesticDNSDomain": "https://77.88.8.8/dns-query",
        "DomesticDNSIP": "77.88.8.8",
        "Geoipurl": f"{base}/geoip.dat",
        "Geositeurl": f"{base}/geosite.dat",
        "LastUpdated": str(updated if updated is not None else int(time.time())),
        "DnsHosts": {"1.1.1.1": "1.1.1.1", "77.88.8.8": "77.88.8.8"},
        "DirectSites": direct_sites,
        "DirectIp": DIRECT_IP,
        "ProxySites": PROXY_SITES,
        "ProxyIp": PROXY_IP,
        "BlockSites": BLOCK_SITES,
        "BlockIp": [],
        "RouteOrder": "block-proxy-direct",
        "DomainStrategy": "IPIfNonMatch",
        "FakeDNS": "false",
    }


def deeplink(value: dict) -> str:
    raw = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return "happ://routing/onadd/" + base64.b64encode(raw).decode("ascii")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--subscription-domain", required=True)
    parser.add_argument("--updated", type=int)
    parser.add_argument("--own-zone",action='append',help='Owned root zone; repeat for a two-domain installation')
    parser.add_argument("--output", type=pathlib.Path)
    args = parser.parse_args()
    value = profile(args.subscription_domain, args.updated,args.own_zone)
    document = {"schema_version": 1, "profile": value, "deeplink": deeplink(value)}
    text = json.dumps(document, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        if args.output.exists():
            raise ValueError("выходной файл уже существует")
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
        args.output.chmod(0o600)
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        print(f"Ошибка: {error}", file=__import__("sys").stderr)
        raise SystemExit(1)
