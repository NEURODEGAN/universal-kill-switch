"""Icon and installer pictures from assets/logo.png."""
import os
import sys

from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ks import art  # noqa: E402

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
art.icon().save(os.path.join(out, "app.ico"), sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (256, 256)])
art.logo(232).save(os.path.join(out, "wizard_small.bmp"))

W, H = 492, 942  # 164x314 at 300%
side = Image.new("RGB", (W, H), art.BG)
side.paste(art.logo(440), (26, 190))
d = ImageDraw.Draw(side)
fonts = os.path.join(os.environ["WINDIR"], "Fonts")
for text, name, size, y, color in (("NEURODEGAN", "seguibl.ttf", 58, 650, "#f3f4f7"), ("KillSwitch", "seguisb.ttf", 46, 722, art.BRAND)):
    d.text((W / 2, y), text, font=ImageFont.truetype(os.path.join(fonts, name), size), fill=color, anchor="ma")
side.save(os.path.join(out, "wizard.bmp"))
