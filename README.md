# AES Image Encryption & Decryption (Python / PyQt6)

A simplified Python port of the JavaFX AES Image Encryption & Decryption desktop application, preserving every feature, workflow, GUI layout, and binary encrypted-image format.

## Features

- **Multi-Mode AES Encryption & Decryption (`ECB`, `CBC`, `CTR`):**
  - **ECB:** Deterministic block encryption with PKCS#7 padding and no IV (demonstrates visual pattern leakage).
  - **CBC:** Cipher Block Chaining with a random 16-byte IV and PKCS#7 padding.
  - **CTR:** Stream cipher mode with a random 16-byte IV/nonce and zero padding overhead.
- **Lossless Metadata Packaging:**
  - Extracts 24-bit `BGR` pixel bytes (compatible with the JavaFX `TYPE_3BYTE_BGR` layout).
  - Embeds ciphertext length, IV length, IV bytes, and trailing padding bytes in an appended bottom row (`height + 1`) and exports strictly as lossless `.png`.
- **Key Management:**
  - Generates cryptographically random 128-bit AES keys (and validates 128/192/256-bit Base64 keys).
  - Supports copying/pasting Base64 keys and saving/loading `.key` / `.txt` files.
- **Side-by-Side PyQt6 GUI:**
  - Matches the JavaFX layout with mode selector, Base64 key bar, 320x320 input/output image previews, Encrypt/Decrypt actions, and live status feedback.

## Project Structure

```text
AES-Image-Encryption-Python/
├── main.py             # PyQt6 GUI and event handlers
├── aes_crypto.py       # AES modes (ECB/CBC/CTR), IV generation, and Base64 key management
├── image_processor.py  # BGR pixel extraction, metadata row packing/unpacking, image rebuild
├── test_app.py         # Unit & GUI verification tests
├── requirements.txt    # Python dependencies
└── README.md
```

## Setup & Run

```bash
pip install -r requirements.txt
python3 main.py
```

## Run Tests

```bash
python3 -m unittest test_app.py -v
```
