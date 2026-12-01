import json, urllib.request, os, math

SRC = "https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_110m_admin_0_countries.geojson"
OUT = os.path.join(os.path.dirname(__file__), "ui", "world.json")

raw = urllib.request.urlopen(SRC, timeout=120).read()
data = json.loads(raw)

rings = []
for f in data["features"]:
    g = f.get("geometry") or {}
    t = g.get("type")
    polys = g.get("coordinates") or []
    if t == "Polygon":
        polys = [polys]
    elif t != "MultiPolygon":
        continue
    for poly in polys:
        for ring in poly:
            pts = []
            for x, y in ring:
                px = round(x, 1)
                py = round(y, 1)
                if pts and pts[-1][0] == px and pts[-1][1] == py:
                    continue
                pts.append([px, py])
            if len(pts) < 4:
                continue
            # rough area filter to drop tiny islands
            area = 0.0
            for i in range(len(pts) - 1):
                area += pts[i][0] * pts[i + 1][1] - pts[i + 1][0] * pts[i][1]
            if abs(area) < 0.5:
                continue
            rings.append(pts)

out = {"rings": rings}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="utf-8") as fh:
    json.dump(out, fh, separators=(",", ":"))
print("rings", len(rings), "bytes", os.path.getsize(OUT))
