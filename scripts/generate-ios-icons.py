"""Generate Windows assets from the pinned iOS source, no artistic redesign."""
from pathlib import Path
from PIL import Image, ImageDraw, ImageChops
import argparse, hashlib, json

parser=argparse.ArgumentParser()
parser.add_argument("source",type=Path)
parser.add_argument("resources",type=Path)
args=parser.parse_args()
raw=args.source.read_bytes()
blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
assert blob=="47cc61d6e1c7864df21d40f2b070781fa4003b8f",blob
img=Image.open(args.source).convert("RGBA")
assert img.size==(1024,1024),img.size
alpha=img.getchannel("A")
assert alpha.getextrema()==(0,255)
assert all(alpha.getpixel(p)==0 for p in ((0,0),(0,1023),(1023,0),(1023,1023)))
out=args.resources
(out/"icons").mkdir(parents=True,exist_ok=True)
resample=Image.Resampling.LANCZOS
sizes=[(n,n) for n in (16,24,32,48,64,128,256)]
img.save(out/"icon.ico",sizes=sizes)
# Keep a contrasting, outlined diagonal slash recognizable at 16 pixels.
stopped=img.copy()
d=ImageDraw.Draw(stopped)
d.line((185,839,839,185),fill=(24,24,24,255),width=144)
d.line((185,839,839,185),fill=(255,255,255,255),width=92)
stopped.putalpha(ImageChops.multiply(stopped.getchannel("A"),alpha))
for name,source in [("tray",img),("trayStopped",stopped)]:
    source.save(out/(name+".ico"),sizes=sizes)
    for suffix,n in [("",16),("@2x",32)]:
        source.resize((n,n),resample).save(out/(name+suffix+".png"))
img.save(out/"icons/1024x1024.png")
img.resize((512,512),resample).save(out/"icons/512x512.png")
for name in ("icon","tray","trayStopped"):
    with Image.open(out/(name+".ico")) as ico:
        assert set(ico.ico.sizes())==set(sizes), (name,ico.ico.sizes())
        for size in sizes:
            frame=ico.ico.getimage(size).convert("RGBA")
            assert frame.getpixel((0,0))[3]==0,(name,size,"opaque corner")
assert (out/"tray.ico").read_bytes()!=(out/"trayStopped.ico").read_bytes()
print(json.dumps({"ios_blob":blob,"ios_sha256":hashlib.sha256(raw).hexdigest(),"ico_sizes":[n for n,_ in sizes]},indent=2))
