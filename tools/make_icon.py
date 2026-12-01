"""Рисует иконку ThodNet: тёмный квадрат с сетью узлов."""
from PIL import Image, ImageDraw
import math
import os

S = 1024
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(img)

# фон
d.rounded_rectangle([0, 0, S, S], radius=int(S * 0.22), fill=(23, 24, 27, 255))
# мягкое свечение
glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
gd = ImageDraw.Draw(glow)
gd.ellipse([S * 0.08, S * 0.02, S * 0.92, S * 0.86], fill=(129, 170, 255, 40))
img = Image.alpha_composite(img, glow)
d = ImageDraw.Draw(img)

cx, cy = S * 0.5, S * 0.52
accent = (129, 170, 255, 255)
accent_soft = (129, 170, 255, 150)
muted = (152, 156, 165, 255)
line = (129, 170, 255, 90)

# орбита
r = S * 0.30
d.ellipse([cx - r, cy - r, cx + r, cy + r], outline=accent_soft, width=int(S * 0.022))

# лучи и спутники
nodes = [(-0.86, -0.55), (0.90, -0.62), (0.62, 0.86), (-0.72, 0.80)]
for nx, ny in nodes:
    x, y = cx + nx * r, cy + ny * r
    d.line([cx, cy, x, y], fill=line, width=int(S * 0.018))
    rr = S * 0.052
    d.ellipse([x - rr, y - rr, x + rr, y + rr], fill=muted)

# центральный узел
for k, alpha in ((0.150, 55), (0.110, 90), (0.082, 255)):
    rr = S * k
    d.ellipse([cx - rr, cy - rr, cx + rr, cy + rr], fill=(129, 170, 255, alpha))
d.ellipse([cx - S * 0.036, cy - S * 0.036, cx + S * 0.036, cy + S * 0.036], fill=(236, 237, 240, 255))

os.makedirs("assets", exist_ok=True)
img.save("assets/icon.png")
sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
img.save("assets/icon.ico", sizes=sizes)
print("ok", os.path.getsize("assets/icon.ico"))
