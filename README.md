# killsis-stego

Hides an encrypted file inside a PNG or BMP image. The picture looks the same, the file only comes back out with the right password.

```
killsis-stego embed photo.png secret.zip -o photo-out.png
killsis-stego extract photo-out.png
```

Password comes from `--password`, the `KILLSIS_STEGO_PASSWORD` env var, or a prompt if you run it in a terminal.

## How it works

The file is encrypted first, hidden second. Password goes through Argon2id (scrypt if you switch it in config), payload is AES-256-GCM, so even if somebody finds the hidden bits they get ciphertext and a very slow password guess. The header with the file name, size and SHA-256 is encrypted too. Only a small bootstrap sits in the open: magic, format version, KDF parameters, salt, nonce. That part tells an analyst "something is here" if they go looking for this exact format, it does not tell them what or whose.

Bits go into the least significant bit of each RGB channel, 1 bit per channel by default, 2 if you want double capacity and slightly more noise. Positions are scattered pseudo-randomly across the whole image, seeded from the derived key, so the payload is not sitting in the first rows of pixels like in every tutorial. Wrong password means wrong positions and a failed GCM tag, it just errors out, no partial garbage.

Decoy mode: `--decoy-file` with its own password splits the image in two halves, real payload in one, decoy in the other. Each password extracts only its own file. Capacity per file halves, that is the trade.

## Capacity

Roughly `width * height * 3 * bits / 8` bytes, minus a few hundred bytes of header and crypto overhead. A 1920x1080 photo at 1 bit holds about 750 KB, at 2 bits about 1.5 MB. Ask the tool instead of guessing:

```
killsis-stego capacity photo.png
killsis-stego capacity photo.png --bits 2 --decoy
```

## Why PNG, not JPEG

JPEG is lossy. It rewrites pixel values when it compresses, and the least significant bits are the first thing it throws away. Hide data in a JPEG, re-save it once, data is gone. So input can be anything Pillow opens, output is forced to PNG or BMP. Same warning for sending the result anywhere: if a chat app or social network recompresses the image, the payload dies. Send the file as a document/attachment, not as a photo.

## Detect

```
killsis-stego detect suspicious.png
killsis-stego batch-detect --dir ./images
```

Chi-square test on LSB value pairs plus LSB entropy, rolled into a 0-100 score. Natural images have uneven pairs, embedded random ciphertext evens them out. Honest limits: this catches naive or heavy embedding. A small payload scattered in a big noisy photo will score low, a heavily processed clean image can score high, and plenty of real photos sit in the middle. It is a "worth a closer look" meter, not proof. Thresholds are in config if your images behave differently.

## Batch

```
killsis-stego batch-embed --dir ./covers --payload secret.zip --out-dir ./out
killsis-stego batch-extract --dir ./out --out-dir ./recovered
```

## Config

Copy `config.example.json` to `config.json` and change what you need: bits per channel, KDF and its cost parameters, detect thresholds, batch extensions. KDF parameters are stored in the image itself, so extracting works even if your config changed since embedding.

## Build the exe

Grab it from Actions artifacts or a release, it builds itself on every push. Locally on Windows: `build.bat`. From source anywhere:

```
pip install -r requirements.txt
python stego.py --help
python tests/test_stego.py
```

## Limits, plainly

Steganography hides existence, encryption protects content, neither makes you invisible. The bootstrap magic is a fingerprint for this tool. File size is bounded by the image. Recompression, resizing or cropping destroys the payload. And if the password is weak, Argon2id slows guessing down, it does not save you.
