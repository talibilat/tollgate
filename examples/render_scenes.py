"""Turn scenes.json from demo.py into one HTML page per scene, for screenshots.

    python3 examples/render_scenes.py scenes.json out_dir
"""
import html
import json
import os
import sys

COLORS = {"agent": "#7aa2f7", "cmd": "#e0af68", "out": "#c0caf5", "block": "#f7768e", "ok": "#9ece6a"}

PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>{title}</title><style>
body{{margin:0;background:#0f1117;font-family:-apple-system,Segoe UI,sans-serif;display:flex;justify-content:center;padding:32px}}
.card{{width:880px}}
h1{{color:#e6e9f2;font-size:22px;margin:0 0 6px}}
p{{color:#9aa3b8;font-size:15px;margin:0 0 18px;line-height:1.45}}
pre{{background:#1a1d27;border:1px solid #2a2f3f;border-radius:10px;padding:18px 20px;margin:0;
font:14px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;word-break:break-word}}
pre div{{min-height:1.55em}}
</style></head><body><div class="card"><h1>{title}</h1><p>{caption}</p><pre>{body}</pre></div></body></html>"""


def main(scenes_path, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    with open(scenes_path) as handle:
        scenes = json.load(handle)
    for index, scene in enumerate(scenes, 1):
        rows = "".join(
            f'<div style="color:{COLORS.get(l["kind"], "#c0caf5")}">{html.escape(l["text"])}</div>'
            for l in scene["lines"]
        )
        page = PAGE.format(title=html.escape(scene["title"]), caption=html.escape(scene["caption"]), body=rows)
        with open(os.path.join(out_dir, f"scene{index}.html"), "w") as handle:
            handle.write(page)
    print(f"wrote {len(scenes)} pages to {out_dir}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
