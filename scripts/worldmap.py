#!/usr/bin/env python3
"""Builds crates/security/data/world.bin, the world map behind the inbound map, from Natural Earth
(public domain): country outlines from the 1:110m admin-0 countries, and names and label points
for every country from the 1:50m one (small countries have no outline at 1:110m).

    curl -LO https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_110m_admin_0_countries.geojson
    curl -LO https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_50m_admin_0_countries.geojson
    python3 scripts/worldmap.py ne_110m_admin_0_countries.geojson ne_50m_admin_0_countries.geojson

Format, little-endian: b"N4WM", u16 country count, then per country: 2 bytes ISO 3166 alpha-2
("--" for land without a code), u8 name length and the Japanese name in UTF-8, i16 label
longitude and latitude in hundredths of a degree, u16 ring count, and per ring a u16 point count
and that many i16 (longitude, latitude) pairs in hundredths of a degree.
"""

import json
import os
import struct
import sys

OUT = os.path.join(os.path.dirname(__file__), "..", "crates", "security", "data", "world.bin")


def code(props):
    for key in ("ISO_A2_EH", "ISO_A2"):
        c = props.get(key) or ""
        if len(c) == 2 and c.isalpha():
            return c.upper()
    return "--"


def rings(geometry):
    if geometry["type"] == "Polygon":
        polys = [geometry["coordinates"]]
    else:
        polys = geometry["coordinates"]
    for poly in polys:
        for ring in poly:
            pts = [(round(x * 100), round(y * 100)) for x, y in ring]
            out = [pts[0]]
            for p in pts[1:]:
                if p != out[-1]:
                    out.append(p)
            if len(out) > 1 and out[0] == out[-1]:
                out.pop()
            if len(out) >= 3:
                yield out


def main(coarse_path, fine_path):
    coarse = json.load(open(coarse_path, encoding="utf-8"))["features"]
    fine = json.load(open(fine_path, encoding="utf-8"))["features"]

    countries = {}  # code -> [name, label, rings]
    order = []
    for f in fine:
        p = f["properties"]
        c = code(p)
        if c == "--" or c in countries:
            continue
        countries[c] = [p.get("NAME_JA") or p.get("NAME") or c, (p["LABEL_X"], p["LABEL_Y"]), []]
        order.append(c)
    unnamed = []
    for f in coarse:
        c = code(f["properties"])
        rs = list(rings(f["geometry"]))
        if c in countries:
            countries[c][2].extend(rs)
        else:
            unnamed.extend(rs)
    if unnamed:
        countries["--"] = ["", (0, 0), unnamed]
        order.append("--")

    buf = bytearray(b"N4WM")
    buf += struct.pack("<H", len(order))
    for c in order:
        name, (lx, ly), rs = countries[c]
        n = name.encode("utf-8")[:255]
        buf += c.encode("ascii") + struct.pack("<B", len(n)) + n
        buf += struct.pack("<hhH", round(lx * 100), round(ly * 100), len(rs))
        for r in rs:
            buf += struct.pack("<H", len(r))
            for x, y in r:
                buf += struct.pack("<hh", x, y)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "wb") as f:
        f.write(buf)
    print(f"{os.path.normpath(OUT)}: {len(order)} countries, {len(buf)} bytes")


if __name__ == "__main__":
    main(*sys.argv[1:3])
