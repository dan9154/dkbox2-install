#!/usr/bin/env python3
"""Merge Xray GeoSiteList/GeoIPList assets without extra VPS dependencies.

The wire format is the public Xray geodat.proto. Unknown fields inside entries
are preserved; repeated domain/CIDR records are deduplicated byte-for-byte.
"""

from __future__ import annotations

import argparse
import pathlib


def varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 70, 7):
        if offset >= len(data):
            raise ValueError("Truncated protobuf varint")
        byte = data[offset]
        offset += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, offset
    raise ValueError("Invalid protobuf varint")


def encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("Negative protobuf varint")
    output = bytearray()
    while value > 127:
        output.append((value & 127) | 128)
        value >>= 7
    output.append(value)
    return bytes(output)


def fields(data: bytes) -> list[tuple[int, int, bytes, bytes]]:
    """Return field number, wire type, payload and complete encoded field."""
    output = []
    offset = 0
    while offset < len(data):
        start = offset
        key, offset = varint(data, offset)
        number, wire = key >> 3, key & 7
        if not number:
            raise ValueError("Invalid protobuf field number")
        if wire == 0:
            _, end = varint(data, offset)
            payload = data[offset:end]
        elif wire == 1:
            end = offset + 8
            payload = data[offset:end]
        elif wire == 2:
            size, offset = varint(data, offset)
            end = offset + size
            payload = data[offset:end]
        elif wire == 5:
            end = offset + 4
            payload = data[offset:end]
        else:
            raise ValueError(f"Unsupported protobuf wire type: {wire}")
        if end > len(data):
            raise ValueError("Truncated protobuf field")
        output.append((number, wire, payload, data[start:end]))
        offset = end
    return output


def length_field(number: int, payload: bytes) -> bytes:
    return encode_varint((number << 3) | 2) + encode_varint(len(payload)) + payload


def entries(data: bytes) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    for number, wire, payload, _ in fields(data):
        if number != 1 or wire != 2:
            raise ValueError("Unexpected geodata top-level field")
        codes = [part.decode("utf-8") for field, kind, part, _ in fields(payload)
                 if field == 1 and kind == 2]
        if len(codes) != 1 or not codes[0] or codes[0].upper() != codes[0]:
            raise ValueError("Invalid geodata category code")
        if codes[0] in result:
            raise ValueError(f"Duplicate geodata category: {codes[0]}")
        result[codes[0]] = payload
    if not result:
        raise ValueError("Empty geodata file")
    return result


def merge_entry(primary: bytes, secondary: bytes, kind: str) -> bytes:
    first, second = fields(primary), fields(secondary)
    if kind == "geoip":
        # Reverse-match is entry-wide. Mixing opposing meanings is unsafe.
        def reversed_match(items: list[tuple[int, int, bytes, bytes]]) -> int:
            values = [varint(part, 0)[0] for n, wire, part, _ in items
                      if n == 3 and wire == 0]
            return values[-1] if values else 0
        if reversed_match(first) != reversed_match(second):
            raise ValueError("Conflicting GeoIP reverse-match setting")
    seen = {part for n, wire, part, _ in first if n == 2 and wire == 2}
    additions = []
    for n, wire, part, raw in second:
        if n == 2 and wire == 2 and part not in seen:
            additions.append(raw)
            seen.add(part)
    return primary + b"".join(additions)


def merge(primary: bytes, secondary: bytes, kind: str) -> tuple[bytes, dict[str, int]]:
    a, b = entries(primary), entries(secondary)
    if kind not in {"geosite", "geoip"}:
        raise ValueError("Unknown geodata kind")
    result = bytearray()
    for code in sorted(a.keys() | b.keys()):
        if code in a and code in b:
            entry = merge_entry(a[code], b[code], kind)
        else:
            entry = a.get(code, b.get(code))
        result.extend(length_field(1, entry))
    return bytes(result), {"primary": len(a), "secondary": len(b),
                           "shared": len(a.keys() & b.keys()), "merged": len(a.keys() | b.keys())}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", choices=["geosite", "geoip"], required=True)
    parser.add_argument("--primary", type=pathlib.Path, required=True)
    parser.add_argument("--secondary", type=pathlib.Path, required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Output file already exists")
    result, counts = merge(args.primary.read_bytes(), args.secondary.read_bytes(), args.kind)
    args.output.write_bytes(result)
    print(f"{args.kind}: {counts}")


if __name__ == "__main__":
    main()
