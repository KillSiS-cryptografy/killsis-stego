#!/usr/bin/env python3
import argparse
import getpass
import hashlib
import json
import math
import os
import random
import struct
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from PIL import Image

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:
    Argon2id = None

MAGIC = b"KSST"
VERSION = 1
BOOT_LEN = 43
BOOT_CHANNELS = BOOT_LEN * 8
KDF_IDS = {"argon2id": 1, "scrypt": 2}

DEFAULTS = {
    "embed": {
        "bits_per_channel": 1,
        "output_format": "png",
        "overwrite": False,
        "report_psnr": True,
    },
    "crypto": {
        "kdf": "argon2id",
        "argon2_time": 3,
        "argon2_memory_kib": 65536,
        "argon2_parallelism": 4,
        "scrypt_n": 32768,
        "scrypt_r": 8,
        "scrypt_p": 1,
        "salt_len": 16,
    },
    "detect": {
        "chi2_log_weight": 28.0,
        "suspicious_score": 40,
        "likely_score": 70,
    },
    "batch": {
        "extensions": [".png", ".bmp"],
        "stop_on_error": False,
    },
}


class StegoError(Exception):
    pass


def merge_cfg(base, extra):
    out = dict(base)
    for key, val in extra.items():
        if isinstance(val, dict) and isinstance(out.get(key), dict):
            merged = dict(out[key])
            merged.update(val)
            out[key] = merged
        else:
            out[key] = val
    return out


def load_config(path=None):
    cfg = json.loads(json.dumps(DEFAULTS))
    candidates = []
    if path:
        candidates.append(Path(path))
    elif os.environ.get("KILLSIS_STEGO_CONFIG"):
        candidates.append(Path(os.environ["KILLSIS_STEGO_CONFIG"]))
    else:
        candidates.append(Path.cwd() / "config.json")
        candidates.append(Path(__file__).resolve().parent / "config.json")
    for cand in candidates:
        if cand.is_file():
            try:
                user = json.loads(cand.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise StegoError(f"bad config {cand}: {exc}")
            cfg = merge_cfg(cfg, user)
            break
        elif path:
            raise StegoError(f"config not found: {cand}")
    validate_config(cfg)
    return cfg


def validate_config(cfg):
    bits = cfg["embed"]["bits_per_channel"]
    if bits not in (1, 2):
        raise StegoError("bits_per_channel must be 1 or 2")
    if cfg["embed"]["output_format"].lower() not in ("png", "bmp"):
        raise StegoError("output_format must be png or bmp, lossy formats destroy the payload")
    crypto = cfg["crypto"]
    if crypto["kdf"] not in KDF_IDS:
        raise StegoError("kdf must be argon2id or scrypt")
    if crypto["salt_len"] != 16:
        raise StegoError("salt_len is fixed at 16 in this format version")
    n = crypto["scrypt_n"]
    if n < 1024 or n & (n - 1):
        raise StegoError("scrypt_n must be a power of two, at least 1024")
    if crypto["argon2_time"] < 1 or crypto["argon2_parallelism"] < 1:
        raise StegoError("argon2 time and parallelism must be at least 1")
    if crypto["argon2_memory_kib"] < 8192:
        raise StegoError("argon2_memory_kib below 8192 is too weak, refusing")
    det = cfg["detect"]
    if not 0 <= det["suspicious_score"] < det["likely_score"] <= 100:
        raise StegoError("detect scores must satisfy 0 <= suspicious < likely <= 100")
    if det["chi2_log_weight"] <= 0:
        raise StegoError("detect chi2_log_weight must be positive")


def kdf_params_from_cfg(cfg):
    crypto = cfg["crypto"]
    if crypto["kdf"] == "argon2id":
        return (crypto["argon2_time"], crypto["argon2_memory_kib"], crypto["argon2_parallelism"])
    return (int(math.log2(crypto["scrypt_n"])), crypto["scrypt_r"], crypto["scrypt_p"])


def pack_kdf_params(kdf_name, params):
    if kdf_name == "argon2id":
        return struct.pack(">BIB", params[0], params[1], params[2])
    return bytes([params[0], params[1], params[2], 0, 0, 0])


def unpack_kdf_params(kdf_name, raw):
    if kdf_name == "argon2id":
        return struct.unpack(">BIB", raw)
    return (raw[0], raw[1], raw[2])


def derive_key(password, salt, kdf_name, params):
    if kdf_name == "argon2id":
        if Argon2id is None:
            raise StegoError("this build has no Argon2id support, upgrade cryptography or use scrypt")
        kdf = Argon2id(salt=salt, length=32, iterations=params[0],
                       lanes=params[2], memory_cost=params[1])
        return kdf.derive(password)
    kdf = Scrypt(salt=salt, length=32, n=1 << params[0], r=params[1], p=params[2])
    return kdf.derive(password)


def open_image(path):
    try:
        img = Image.open(path)
        img.load()
    except Exception as exc:
        raise StegoError(f"cannot open image {path}: {exc}")
    if img.mode in ("RGBA", "LA"):
        return img.convert("RGBA")
    return img.convert("RGB")


def channel_count(img):
    return img.width * img.height * 3


def byte_pos(channel_idx, stride):
    return (channel_idx // 3) * stride + (channel_idx % 3)


def write_stream(data, stride, positions, blob, bits):
    mask = (1 << bits) - 1
    total_bits = len(blob) * 8
    blob_int = int.from_bytes(blob, "big")
    for i, chan in enumerate(positions):
        shift = total_bits - bits * (i + 1)
        if shift >= 0:
            chunk = (blob_int >> shift) & mask
        else:
            chunk = (blob_int << (-shift)) & mask
        pos = byte_pos(chan, stride)
        data[pos] = (data[pos] & (~mask & 0xFF)) | chunk


def read_stream(data, stride, positions, nbytes, bits):
    mask = (1 << bits) - 1
    acc = 0
    got = 0
    for chan in positions:
        acc = (acc << bits) | (data[byte_pos(chan, stride)] & mask)
        got += bits
        if got >= nbytes * 8:
            break
    extra = got - nbytes * 8
    if extra > 0:
        acc >>= extra
    return acc.to_bytes(nbytes, "big")


def scatter_positions(seed_material, lo, hi, count):
    if count > hi - lo:
        raise StegoError("payload does not fit in this image")
    seed = int.from_bytes(hashlib.sha256(seed_material).digest(), "big")
    rng = random.Random(seed)
    seen = set()
    out = []
    while len(out) < count:
        pick = rng.randrange(lo, hi)
        if pick in seen:
            continue
        seen.add(pick)
        out.append(pick)
    return out


def slot_capacity(slot_len, bits, name_len=16):
    stream_bytes = max(0, (slot_len - BOOT_CHANNELS) * bits // 8)
    header_guess = 120 + name_len
    overhead = header_guess + 16 + 12 + 16 + 2 + name_len
    return stream_bytes, max(0, stream_bytes - overhead)


def build_inner(name, payload):
    name_raw = name.encode("utf-8")
    if len(name_raw) > 65535:
        raise StegoError("file name too long")
    return struct.pack(">H", len(name_raw)) + name_raw + payload


def embed_slot(data, stride, lo, hi, name, payload, password, cfg):
    bits = cfg["embed"]["bits_per_channel"]
    kdf_name = cfg["crypto"]["kdf"]
    params = kdf_params_from_cfg(cfg)
    salt = os.urandom(cfg["crypto"]["salt_len"])
    key = derive_key(password, salt, kdf_name, params)
    inner = build_inner(name, payload)
    blob_nonce = os.urandom(12)
    blob = blob_nonce + AESGCM(key).encrypt(blob_nonce, inner, MAGIC)
    header = {
        "name": name,
        "size": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "blob_len": len(blob),
    }
    header_raw = json.dumps(header, separators=(",", ":")).encode("utf-8")
    header_nonce = os.urandom(12)
    boot_prefix = MAGIC + bytes([VERSION, bits, KDF_IDS[kdf_name]]) + pack_kdf_params(kdf_name, params) + salt + header_nonce
    header_ct = AESGCM(key).encrypt(header_nonce, header_raw, boot_prefix)
    boot = boot_prefix + struct.pack(">H", len(header_ct))
    stream = header_ct + blob
    need_channels = math.ceil(len(stream) * 8 / bits)
    if lo + BOOT_CHANNELS + need_channels > hi:
        raw, approx = slot_capacity(hi - lo, bits, len(name.encode("utf-8")))
        raise StegoError(
            f"payload too big for this image: file is {len(payload)} bytes, "
            f"this slot holds about {approx} bytes at {bits} bit(s) per channel")
    write_stream(data, stride, range(lo, lo + BOOT_CHANNELS), boot, 1)
    positions = scatter_positions(key + salt, lo + BOOT_CHANNELS, hi, need_channels)
    write_stream(data, stride, positions, stream, bits)
    return len(stream)


def parse_boot(data, stride, lo, hi):
    if hi - lo <= BOOT_CHANNELS:
        return None
    boot = read_stream(data, stride, range(lo, lo + BOOT_CHANNELS), BOOT_LEN, 1)
    if boot[:4] != MAGIC:
        return None
    version, bits, kdf_id = boot[4], boot[5], boot[6]
    if version != VERSION or bits not in (1, 2):
        return None
    kdf_name = None
    for name, num in KDF_IDS.items():
        if num == kdf_id:
            kdf_name = name
    if kdf_name is None:
        return None
    params = unpack_kdf_params(kdf_name, boot[7:13])
    salt = boot[13:29]
    header_nonce = boot[29:41]
    header_len = struct.unpack(">H", boot[41:43])[0]
    return {
        "bits": bits,
        "kdf": kdf_name,
        "params": params,
        "salt": salt,
        "header_nonce": header_nonce,
        "header_len": header_len,
        "prefix": boot[:41],
    }


def extract_slot(data, stride, lo, hi, password, key_cache):
    boot = parse_boot(data, stride, lo, hi)
    if boot is None:
        return None
    cache_key = (boot["kdf"], boot["params"], boot["salt"], hashlib.sha256(password).digest())
    if cache_key not in key_cache:
        try:
            key_cache[cache_key] = derive_key(password, boot["salt"], boot["kdf"], boot["params"])
        except Exception:
            return None
    key = key_cache[cache_key]
    bits = boot["bits"]
    header_channels = math.ceil(boot["header_len"] * 8 / bits)
    if lo + BOOT_CHANNELS + header_channels > hi:
        return None
    try:
        positions = scatter_positions(key + boot["salt"], lo + BOOT_CHANNELS, hi, header_channels)
        header_ct = read_stream(data, stride, positions, boot["header_len"], bits)
        header_raw = AESGCM(key).decrypt(boot["header_nonce"], header_ct, boot["prefix"])
        header = json.loads(header_raw.decode("utf-8"))
        blob_len = int(header["blob_len"])
        total_channels = math.ceil((boot["header_len"] + blob_len) * 8 / bits)
        if lo + BOOT_CHANNELS + total_channels > hi:
            return None
        positions = scatter_positions(key + boot["salt"], lo + BOOT_CHANNELS, hi, total_channels)
        stream = read_stream(data, stride, positions, boot["header_len"] + blob_len, bits)
        blob = stream[boot["header_len"]:]
        inner = AESGCM(key).decrypt(blob[:12], blob[12:], MAGIC)
    except (InvalidTag, ValueError, KeyError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    if len(inner) < 2:
        return None
    name_len = struct.unpack(">H", inner[:2])[0]
    name = inner[2:2 + name_len].decode("utf-8", errors="replace")
    payload = inner[2 + name_len:]
    if len(payload) != header.get("size"):
        return None
    if hashlib.sha256(payload).hexdigest() != header.get("sha256"):
        raise StegoError("payload decrypted but integrity check failed, image is damaged")
    return name, payload


def slots_for(total, decoy):
    if not decoy:
        return [(0, total)]
    half = total // 2
    return [(0, half), (half, total)]


def psnr_db(before, after):
    if len(before) != len(after) or not before:
        return float("inf")
    mse = sum((a - b) ** 2 for a, b in zip(before, after)) / len(before)
    if mse == 0:
        return float("inf")
    return 10 * math.log10(255 * 255 / mse)


def embed_file(image_path, payload_path, out_path, password, cfg, decoy_path=None, decoy_password=None):
    out = Path(out_path)
    if out.suffix.lower() not in (".png", ".bmp"):
        raise StegoError("output must be .png or .bmp, JPEG would destroy the hidden data")
    if out.exists() and not cfg["embed"]["overwrite"]:
        raise StegoError(f"{out} already exists, pass --force to overwrite")
    img = open_image(image_path)
    stride = len(img.mode)
    data = bytearray(img.tobytes())
    before = bytes(data)
    payload = Path(payload_path).read_bytes()
    total = channel_count(img)
    jobs = [(payload_path, payload, password)]
    if decoy_path:
        if not decoy_password:
            raise StegoError("decoy file given but no decoy password")
        jobs.append((decoy_path, Path(decoy_path).read_bytes(), decoy_password))
    slots = slots_for(total, bool(decoy_path))
    for (src, blob, pw), (lo, hi) in zip(jobs, slots):
        embed_slot(data, stride, lo, hi, Path(src).name, blob, pw, cfg)
    result = Image.frombytes(img.mode, img.size, bytes(data))
    result.save(out)
    info = {"out": str(out), "payload_bytes": len(payload), "decoy": bool(decoy_path)}
    if cfg["embed"]["report_psnr"]:
        info["psnr_db"] = round(psnr_db(before, bytes(data)), 2)
    return info


def extract_file(image_path, password, cfg):
    img = open_image(image_path)
    stride = len(img.mode)
    data = bytearray(img.tobytes())
    total = channel_count(img)
    half = total // 2
    layouts = [(0, total), (0, half), (half, total)]
    cache = {}
    for lo, hi in layouts:
        found = extract_slot(data, stride, lo, hi, password, cache)
        if found is not None:
            return found
    raise StegoError("nothing extracted: wrong password, or this image carries no killsis-stego payload")


def capacity_report(image_path, cfg, decoy=False, name_len=16):
    img = open_image(image_path)
    bits = cfg["embed"]["bits_per_channel"]
    total = channel_count(img)
    slots = slots_for(total, decoy)
    rows = []
    for lo, hi in slots:
        raw, approx = slot_capacity(hi - lo, bits, name_len)
        rows.append({"slot_channels": hi - lo, "stream_bytes": raw, "max_file_bytes": approx})
    return {"image": str(image_path), "size": list(img.size), "bits_per_channel": bits, "slots": rows}


def detect_stats(image_path, cfg):
    img = open_image(image_path)
    stride = len(img.mode)
    raw = img.tobytes()
    counts = [0] * 256
    ones = 0
    n = 0
    for idx in range(channel_count(img)):
        val = raw[byte_pos(idx, stride)]
        counts[val] += 1
        ones += val & 1
        n += 1
    chi2 = 0.0
    pairs = 0
    for k in range(128):
        even, odd = counts[2 * k], counts[2 * k + 1]
        expect = (even + odd) / 2
        if expect >= 4:
            chi2 += (even - expect) ** 2 / expect + (odd - expect) ** 2 / expect
            pairs += 1
    df = max(1, pairs - 1)
    z = (chi2 - df) / math.sqrt(2 * df)
    ratio = ones / n if n else 0
    entropy = 0.0
    if 0 < ratio < 1:
        entropy = -(ratio * math.log2(ratio) + (1 - ratio) * math.log2(1 - ratio))
    score = max(0.0, min(100.0, 100 - cfg["detect"]["chi2_log_weight"] * math.log(max(1.0, chi2 / df))))
    if score >= cfg["detect"]["likely_score"]:
        verdict = "likely carries an LSB payload"
    elif score >= cfg["detect"]["suspicious_score"]:
        verdict = "suspicious, LSBs look too even"
    else:
        verdict = "no sign of LSB embedding"
    return {
        "image": str(image_path),
        "chi2": round(chi2, 1),
        "df": df,
        "z": round(z, 2),
        "lsb_one_ratio": round(ratio, 4),
        "lsb_entropy": round(entropy, 4),
        "score": round(score, 1),
        "verdict": verdict,
    }


def grab_password(value, env_name, prompt):
    if value:
        return value.encode("utf-8")
    if os.environ.get(env_name):
        return os.environ[env_name].encode("utf-8")
    if sys.stdin.isatty():
        entered = getpass.getpass(prompt)
        if entered:
            return entered.encode("utf-8")
    raise StegoError("no password given, use --password or the environment variable")


def batch_images(folder, cfg):
    exts = [e.lower() for e in cfg["batch"]["extensions"]]
    found = [p for p in sorted(Path(folder).iterdir()) if p.is_file() and p.suffix.lower() in exts]
    if not found:
        raise StegoError(f"no images with extensions {exts} in {folder}")
    return found


def run_batch_embed(args, cfg):
    password = grab_password(args.password, "KILLSIS_STEGO_PASSWORD", "Password: ")
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    done, failed = 0, 0
    for img_path in batch_images(args.dir, cfg):
        out = out_dir / (img_path.stem + ".png")
        try:
            info = embed_file(img_path, args.payload, out, password, cfg)
            print(f"{img_path.name} -> {out.name}  psnr {info.get('psnr_db')} dB")
            done += 1
        except StegoError as exc:
            print(f"{img_path.name}: {exc}", file=sys.stderr)
            failed += 1
            if cfg["batch"]["stop_on_error"]:
                break
    print(f"embedded into {done} image(s), {failed} failed")
    return 0 if failed == 0 else 1


def run_batch_extract(args, cfg):
    password = grab_password(args.password, "KILLSIS_STEGO_PASSWORD", "Password: ")
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    done, failed = 0, 0
    for img_path in batch_images(args.dir, cfg):
        try:
            name, payload = extract_file(img_path, password, cfg)
            dest = out_dir / Path(name).name
            if dest.exists():
                dest = out_dir / (img_path.stem + "-" + Path(name).name)
            dest.write_bytes(payload)
            print(f"{img_path.name} -> {dest} ({len(payload)} bytes)")
            done += 1
        except StegoError as exc:
            print(f"{img_path.name}: {exc}", file=sys.stderr)
            failed += 1
            if cfg["batch"]["stop_on_error"]:
                break
    print(f"extracted from {done} image(s), {failed} failed")
    return 0 if done else 1


def build_parser():
    parser = argparse.ArgumentParser(prog="killsis-stego",
                                     description="hide encrypted files inside PNG/BMP images")
    parser.add_argument("--config", help="path to config.json")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("embed", help="hide a file in an image")
    p.add_argument("image")
    p.add_argument("payload")
    p.add_argument("-o", "--out", required=True)
    p.add_argument("--password")
    p.add_argument("--decoy-file")
    p.add_argument("--decoy-password")
    p.add_argument("--bits", type=int, choices=[1, 2])
    p.add_argument("--force", action="store_true")

    p = sub.add_parser("extract", help="pull the hidden file back out")
    p.add_argument("image")
    p.add_argument("-o", "--out", help="output file or folder, default current folder")
    p.add_argument("--password")
    p.add_argument("--force", action="store_true")

    p = sub.add_parser("capacity", help="how much fits in this image")
    p.add_argument("image")
    p.add_argument("--bits", type=int, choices=[1, 2])
    p.add_argument("--decoy", action="store_true", help="split capacity for a decoy payload")

    p = sub.add_parser("detect", help="statistical check for LSB payloads")
    p.add_argument("image")

    p = sub.add_parser("batch-embed", help="hide the same file in every image of a folder")
    p.add_argument("--dir", required=True)
    p.add_argument("--payload", required=True)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--password")
    p.add_argument("--force", action="store_true")

    p = sub.add_parser("batch-extract", help="try extracting from every image of a folder")
    p.add_argument("--dir", required=True)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--password")
    p.add_argument("--force", action="store_true")

    p = sub.add_parser("batch-detect", help="run detect on a whole folder")
    p.add_argument("--dir", required=True)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        cfg = load_config(args.config)
        if getattr(args, "bits", None):
            cfg["embed"]["bits_per_channel"] = args.bits
        if getattr(args, "force", False):
            cfg["embed"]["overwrite"] = True
        if args.cmd == "embed":
            password = grab_password(args.password, "KILLSIS_STEGO_PASSWORD", "Password: ")
            decoy_pw = None
            if args.decoy_file:
                decoy_pw = grab_password(args.decoy_password, "KILLSIS_STEGO_DECOY_PASSWORD",
                                         "Decoy password: ")
            info = embed_file(args.image, args.payload, args.out, password, cfg,
                              decoy_path=args.decoy_file, decoy_password=decoy_pw)
            print(f"hidden {info['payload_bytes']} bytes in {info['out']}"
                  + (f" (+ decoy)" if info["decoy"] else "")
                  + (f", psnr {info['psnr_db']} dB" if "psnr_db" in info else ""))
            return 0
        if args.cmd == "extract":
            password = grab_password(args.password, "KILLSIS_STEGO_PASSWORD", "Password: ")
            name, payload = extract_file(args.image, password, cfg)
            dest = Path(args.out) if args.out else Path.cwd()
            if dest.is_dir() or not dest.suffix:
                dest.mkdir(parents=True, exist_ok=True)
                dest = dest / Path(name).name
            if dest.exists() and not cfg["embed"]["overwrite"]:
                raise StegoError(f"{dest} already exists, pass --force to overwrite")
            dest.write_bytes(payload)
            print(f"extracted {dest} ({len(payload)} bytes), integrity ok")
            return 0
        if args.cmd == "capacity":
            report = capacity_report(args.image, cfg, decoy=args.decoy)
            print(f"{report['image']}  {report['size'][0]}x{report['size'][1]}  "
                  f"{report['bits_per_channel']} bit(s) per channel")
            for i, slot in enumerate(report["slots"]):
                label = "slot" if len(report["slots"]) > 1 else "image"
                print(f"{label} {i}: {slot['slot_channels']} channels, "
                      f"fits a file of about {slot['max_file_bytes']} bytes")
            return 0
        if args.cmd == "detect":
            stats = detect_stats(args.image, cfg)
            print(f"score {stats['score']}/100  chi2 {stats['chi2']} (df {stats['df']}, z {stats['z']})  "
                  f"lsb ones {stats['lsb_one_ratio']}  entropy {stats['lsb_entropy']}")
            print(stats["verdict"])
            return 0
        if args.cmd == "batch-embed":
            return run_batch_embed(args, cfg)
        if args.cmd == "batch-extract":
            return run_batch_extract(args, cfg)
        if args.cmd == "batch-detect":
            for img_path in batch_images(args.dir, cfg):
                stats = detect_stats(img_path, cfg)
                print(f"{img_path.name}: score {stats['score']}/100  {stats['verdict']}")
            return 0
    except StegoError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"error: {exc.filename} not found", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
