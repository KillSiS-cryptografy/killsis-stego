#!/usr/bin/env python3
import hashlib
import json
import os
import random
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import stego
from PIL import Image

PASSED = 0


def check(label, cond):
    global PASSED
    assert cond, label
    PASSED += 1
    print(f"ok - {label}")


def fast_cfg(tmp, bits=1):
    cfg_path = Path(tmp) / "config.json"
    cfg_path.write_text(json.dumps({
        "embed": {"bits_per_channel": bits, "overwrite": True},
        "crypto": {"kdf": "argon2id", "argon2_time": 1, "argon2_memory_kib": 8192,
                   "argon2_parallelism": 1},
    }))
    return stego.load_config(str(cfg_path))


def make_photo(path, w=400, h=400, seed=7):
    rng = random.Random(seed)
    px = bytearray()
    for y in range(h):
        for x in range(w):
            base = int(200 * ((x + y) / (w + h)) ** 1.6)
            for _ in range(3):
                val = base + rng.randint(-14, 14)
                px.append(max(0, min(255, val)))
    Image.frombytes("RGB", (w, h), bytes(px)).save(path)


def main():
    tmp = tempfile.mkdtemp(prefix="killsis-stego-test-")
    cfg = fast_cfg(tmp)
    cover = Path(tmp) / "cover.png"
    make_photo(cover)
    secret = Path(tmp) / "secret.bin"
    secret_data = os.urandom(6000)
    secret.write_bytes(secret_data)

    out = Path(tmp) / "hidden.png"
    info = stego.embed_file(cover, secret, out, b"correct horse", cfg)
    name, got = stego.extract_file(out, b"correct horse", cfg)
    check("embed/extract roundtrip", name == "secret.bin" and got == secret_data)
    check("psnr stays high at 1 bit", info["psnr_db"] > 40)

    try:
        stego.extract_file(out, b"wrong password", cfg)
        check("wrong password fails", False)
    except stego.StegoError:
        check("wrong password fails clean", True)

    cfg2 = fast_cfg(tmp, bits=2)
    out2 = Path(tmp) / "hidden2.png"
    info2 = stego.embed_file(cover, secret, out2, b"pw2", cfg2)
    name2, got2 = stego.extract_file(out2, b"pw2", cfg2)
    check("2-bit mode roundtrip", got2 == secret_data)
    check("2-bit psnr still decent", info2["psnr_db"] > 34)

    small = Path(tmp) / "small.png"
    make_photo(small, 60, 60)
    try:
        stego.embed_file(small, secret, Path(tmp) / "nope.png", b"pw", cfg)
        check("capacity exceeded raises", False)
    except stego.StegoError as exc:
        check("capacity exceeded raises with numbers", "too big" in str(exc))

    cap = stego.capacity_report(cover, cfg)
    check("capacity report sane", cap["slots"][0]["max_file_bytes"] > len(secret_data))
    cap_decoy = stego.capacity_report(cover, cfg, decoy=True)
    check("decoy splits capacity", len(cap_decoy["slots"]) == 2
          and cap_decoy["slots"][0]["max_file_bytes"] < cap["slots"][0]["max_file_bytes"])

    decoy = Path(tmp) / "decoy.txt"
    decoy.write_bytes(b"nothing to see here, just holiday plans")
    out3 = Path(tmp) / "both.png"
    stego.embed_file(cover, secret, out3, b"real pw", cfg,
                     decoy_path=decoy, decoy_password=b"decoy pw")
    name_r, got_r = stego.extract_file(out3, b"real pw", cfg)
    name_d, got_d = stego.extract_file(out3, b"decoy pw", cfg)
    check("real password gets real file", got_r == secret_data)
    check("decoy password gets decoy file", got_d == decoy.read_bytes() and name_d == "decoy.txt")

    pos_a = stego.scatter_positions(b"seed-material", 1000, 500000, 500)
    pos_b = stego.scatter_positions(b"seed-material", 1000, 500000, 500)
    pos_c = stego.scatter_positions(b"other-seed", 1000, 500000, 500)
    check("scatter deterministic for same seed", pos_a == pos_b)
    check("scatter differs for other seed", pos_a != pos_c)
    check("scatter positions unique and in range",
          len(set(pos_a)) == 500 and all(1000 <= p < 500000 for p in pos_a))
    prefix = stego.scatter_positions(b"seed-material", 1000, 500000, 120)
    check("scatter prefix stable", prefix == pos_a[:120])

    clean_stats = stego.detect_stats(cover, cfg)
    filler = Path(tmp) / "filler.bin"
    filler.write_bytes(os.urandom(int(cap["slots"][0]["max_file_bytes"] * 0.75)))
    stuffed = Path(tmp) / "stuffed.png"
    stego.embed_file(cover, filler, stuffed, b"pw", cfg)
    stego_stats = stego.detect_stats(stuffed, cfg)
    check("detect scores stego above clean", stego_stats["score"] > clean_stats["score"] + 10)
    check("detect stats computed", 0 <= stego_stats["lsb_one_ratio"] <= 1
          and stego_stats["df"] > 0)

    bmp_out = Path(tmp) / "hidden.bmp"
    stego.embed_file(cover, secret, bmp_out, b"pw", cfg)
    _, got_bmp = stego.extract_file(bmp_out, b"pw", cfg)
    check("bmp roundtrip", got_bmp == secret_data)

    try:
        stego.embed_file(cover, secret, Path(tmp) / "x.jpg", b"pw", cfg)
        check("jpeg output refused", False)
    except stego.StegoError:
        check("jpeg output refused", True)

    rgba = Path(tmp) / "rgba.png"
    Image.new("RGBA", (300, 300), (120, 40, 200, 128)).save(rgba)
    rgba_out = Path(tmp) / "rgba-hidden.png"
    stego.embed_file(rgba, secret, rgba_out, b"pw", cfg)
    _, got_rgba = stego.extract_file(rgba_out, b"pw", cfg)
    check("rgba cover roundtrip, alpha untouched", got_rgba == secret_data
          and Image.open(rgba_out).getpixel((0, 0))[3] == 128)

    scrypt_cfg_path = Path(tmp) / "scrypt.json"
    scrypt_cfg_path.write_text(json.dumps({
        "embed": {"overwrite": True},
        "crypto": {"kdf": "scrypt", "scrypt_n": 16384},
    }))
    scrypt_cfg = stego.load_config(str(scrypt_cfg_path))
    out4 = Path(tmp) / "scrypt.png"
    stego.embed_file(cover, secret, out4, b"pw", scrypt_cfg)
    _, got_scrypt = stego.extract_file(out4, b"pw", cfg)
    check("scrypt payload extracts regardless of local config", got_scrypt == secret_data)

    bad = Path(tmp) / "bad.json"
    bad.write_text(json.dumps({"embed": {"bits_per_channel": 3}}))
    try:
        stego.load_config(str(bad))
        check("bad config rejected", False)
    except stego.StegoError:
        check("bad config rejected", True)

    batch_dir = Path(tmp) / "batch-in"
    batch_dir.mkdir()
    for i in range(3):
        make_photo(batch_dir / f"img{i}.png", 300, 300, seed=i + 1)
    batch_out = Path(tmp) / "batch-out"
    args = type("A", (), {"password": "pw", "dir": str(batch_dir),
                          "payload": str(secret), "out_dir": str(batch_out)})()
    rc = stego.run_batch_embed(args, cfg)
    check("batch embed all", rc == 0 and len(list(batch_out.glob("*.png"))) == 3)
    extract_out = Path(tmp) / "batch-extracted"
    args2 = type("A", (), {"password": "pw", "dir": str(batch_out),
                           "out_dir": str(extract_out)})()
    rc2 = stego.run_batch_extract(args2, cfg)
    extracted = sorted(extract_out.iterdir())
    check("batch extract all", rc2 == 0 and len(extracted) == 3
          and all(p.read_bytes() == secret_data for p in extracted))

    tampered = Path(tmp) / "tampered.png"
    img = Image.open(out)
    px = bytearray(img.tobytes())
    for i in range(0, len(px), 997):
        px[i] ^= 1
    Image.frombytes(img.mode, img.size, bytes(px)).save(tampered)
    try:
        stego.extract_file(tampered, b"correct horse", cfg)
        check("tampered image does not silently yield garbage", False)
    except stego.StegoError:
        check("tampered image rejected", True)

    print(f"\n{PASSED} passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
