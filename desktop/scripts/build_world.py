# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Make the two map files the Security screens use, from Natural Earth's 1:110m countries (public domain).

    python desktop/scripts/build_world.py ne_110m_admin_0_countries.geojson

Writes app/extratunnel/web/security/data/world.json   a slim GeoJSON (name, ISO code, rounded coordinates)
       app/extratunnel/web/security/data/dots.json    the dot-matrix: [lon, lat] of every 2-degree grid point on land
Source: https://github.com/nvkelso/natural-earth-vector (geojson/ne_110m_admin_0_countries.geojson).
"""
import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[2] / "app" / "extratunnel" / "web" / "security" / "data"
STEP = 2.0


def rings(geom):
    if geom["type"] == "Polygon":
        yield geom["coordinates"]
    elif geom["type"] == "MultiPolygon":
        yield from geom["coordinates"]


def inside(x, y, ring):
    hit = False
    j = len(ring) - 1
    for i in range(len(ring)):
        xi, yi = ring[i][0], ring[i][1]
        xj, yj = ring[j][0], ring[j][1]
        if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / ((yj - yi) or 1e-12) + xi:
            hit = not hit
        j = i
    return hit


def main(src):
    data = json.loads(Path(src).read_text(encoding="utf-8"))
    feats, polys = [], []
    for f in data["features"]:
        p = f["properties"]
        iso = p.get("ISO_A2_EH") if p.get("ISO_A2_EH") not in (None, "-99") else p.get("ISO_A2")
        name = p.get("NAME") or p.get("ADMIN")
        if name == "Antarctica":
            continue

        def rnd(c):
            return [rnd(x) for x in c] if isinstance(c[0], list) else [round(c[0], 2), round(c[1], 2)]
        geom = {"type": f["geometry"]["type"], "coordinates": rnd(f["geometry"]["coordinates"])}
        feats.append({"type": "Feature", "properties": {"name": name, "iso": iso}, "geometry": geom})
        for poly in rings(geom):
            outer = poly[0]
            xs, ys = [c[0] for c in outer], [c[1] for c in outer]
            polys.append((min(xs), max(xs), min(ys), max(ys), poly))
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "world.json").write_text(json.dumps({"type": "FeatureCollection", "source": "Natural Earth 1:110m admin 0 countries (public domain)", "features": feats}, separators=(",", ":")))
    dots = []
    lat = -56.0
    while lat <= 78:
        lon = -178.0
        while lon <= 180:
            for x0, x1, y0, y1, poly in polys:
                if x0 <= lon <= x1 and y0 <= lat <= y1 and inside(lon, lat, poly[0]) and not any(inside(lon, lat, h) for h in poly[1:]):
                    dots.append([lon, lat])
                    break
            lon += STEP
        lat += STEP
    (OUT / "dots.json").write_text(json.dumps(dots, separators=(",", ":")))
    print(len(feats), "countries,", len(dots), "dots")


if __name__ == "__main__":
    main(sys.argv[1])
