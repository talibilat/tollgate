"""Draw scenes.json from demo.py as an animated terminal GIF. Needs Pillow.

    python3 examples/make_gif.py scenes.json docs/demo.gif
"""
import json
import sys

from PIL import Image, ImageDraw, ImageFont

W, H = 900, 400
BG, PANEL = (15, 17, 23), (26, 29, 39)
COLORS = {"agent": (122, 162, 247), "cmd": (224, 175, 104), "out": (192, 202, 245),
          "block": (247, 118, 142), "ok": (158, 206, 106)}
MONO = "/System/Library/Fonts/Menlo.ttc"
SANS = "/System/Library/Fonts/Helvetica.ttc"


def frame(title, caption, lines, mono, bold, small):
    img = Image.new("RGB", (W, H), BG)
    draw = ImageDraw.Draw(img)
    draw.text((28, 22), title, font=bold, fill=(230, 233, 242))
    draw.text((28, 54), caption, font=small, fill=(154, 163, 184))
    draw.rounded_rectangle((20, 90, W - 20, H - 20), 10, fill=PANEL, outline=(42, 47, 63))
    y = 106
    for kind, text in lines:
        draw.text((38, y), text, font=mono, fill=COLORS.get(kind, COLORS["out"]))
        y += 22
    return img


def main(scenes_path, out_path):
    mono, bold, small = ImageFont.truetype(MONO, 15), ImageFont.truetype(SANS, 22), ImageFont.truetype(SANS, 15)
    with open(scenes_path) as handle:
        scenes = json.load(handle)
    frames, delays = [], []
    for scene in scenes:
        shown = []
        lines = [(l["kind"], l["text"][:100]) for l in scene["lines"]][:11]
        frames.append(frame(scene["title"], scene["caption"][:110], shown, mono, bold, small))
        delays.append(700)
        for line in lines:
            shown = shown + [line]
            frames.append(frame(scene["title"], scene["caption"][:110], shown, mono, bold, small))
            delays.append(650)
        delays[-1] = 2200
    frames[0].save(out_path, save_all=True, append_images=frames[1:], duration=delays, loop=0, optimize=True)
    print(f"wrote {out_path} ({len(frames)} frames)")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
