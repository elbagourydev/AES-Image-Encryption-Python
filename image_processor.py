"""Image pixel extraction, reconstruction, and encrypted metadata row packing."""

import struct
from dataclasses import dataclass

from PIL import Image

BYTES_PER_PIXEL = 3
METADATA_HEADER_FORMAT = ">IB"  # 4-byte big-endian uint (cipher_length) + 1-byte uchar (iv_length)
METADATA_HEADER_SIZE = struct.calcsize(METADATA_HEADER_FORMAT)


@dataclass(frozen=True)
class EncryptedImagePackage:
    """Unpacked metadata and ciphertext extracted from an encrypted image."""

    original_width: int
    original_height: int
    iv: bytes | None
    ciphertext: bytes


# Converts any image to opaque RGB, compositing alpha onto black to match Java AWT
def _to_rgb(image: Image.Image) -> Image.Image:
    if image.mode == "RGB":
        return image
    if image.mode in ("RGBA", "LA", "PA") or "transparency" in image.info:
        rgba = image.convert("RGBA")
        canvas = Image.new("RGB", rgba.size, (0, 0, 0))  # Black background for transparency
        canvas.paste(rgba, mask=rgba.getchannel("A"))
        return canvas
    return image.convert("RGB")


# Extracts raw 24-bit BGR pixel bytes matching Java's TYPE_3BYTE_BGR layout
def extract_bgr_bytes(image: Image.Image) -> bytes:
    if image is None:
        raise ValueError("Source image cannot be None.")
    return _to_rgb(image).tobytes("raw", "BGR")


# Rebuilds an RGB image from decrypted 24-bit BGR pixel bytes
def rebuild_plain_image(width: int, height: int, decrypted_bytes: bytes) -> Image.Image:
    expected_length = width * height * BYTES_PER_PIXEL
    if decrypted_bytes is None or len(decrypted_bytes) != expected_length:
        raise ValueError("Decrypted data size does not match image dimensions.")
    return Image.frombytes("RGB", (width, height), decrypted_bytes, "raw", "BGR")


# Packs encrypted pixels and a bottom metadata row into a (height + 1) image
def pack_encrypted_image(
    width: int, height: int, ciphertext: bytes, iv: bytes | None
) -> Image.Image:
    pixel_data_length = width * height * BYTES_PER_PIXEL
    extra_padding = len(ciphertext) - pixel_data_length  # 1..16 overflow bytes from PKCS#7
    if extra_padding < 0:
        raise ValueError("Ciphertext is smaller than the image pixel buffer.")

    iv_bytes = iv or b""
    metadata = (
        struct.pack(METADATA_HEADER_FORMAT, len(ciphertext), len(iv_bytes))
        + iv_bytes
        + ciphertext[pixel_data_length:]
    )
    row_bytes = width * BYTES_PER_PIXEL
    if row_bytes < len(metadata):  # Reject narrow images that can't fit metadata in one row
        raise ValueError("Image width is too small to store encryption metadata.")

    full_bytes = ciphertext[:pixel_data_length] + metadata.ljust(row_bytes, b"\x00")
    return Image.frombytes("RGB", (width, height + 1), full_bytes, "raw", "BGR")


# Unpacks original dimensions, IV, and full ciphertext from the bottom metadata row
def unpack_encrypted_image(encrypted_image: Image.Image) -> EncryptedImagePackage:
    if encrypted_image is None or encrypted_image.height < 2:  # Needs >= 1 pixel row + 1 metadata row
        raise ValueError("Invalid encrypted image.")

    original_width = encrypted_image.width
    original_height = encrypted_image.height - 1  # Exclude bottom metadata row
    pixel_data_length = original_width * original_height * BYTES_PER_PIXEL
    row_bytes = original_width * BYTES_PER_PIXEL

    image_bytes = extract_bgr_bytes(encrypted_image)
    cipher_length, iv_length = struct.unpack_from(
        METADATA_HEADER_FORMAT, image_bytes, pixel_data_length
    )
    extra_padding = cipher_length - pixel_data_length

    # Sanity checks to reject normal unencrypted images
    if (
        cipher_length < pixel_data_length
        or extra_padding > 16
        or (METADATA_HEADER_SIZE + iv_length + extra_padding) > row_bytes
    ):
        raise ValueError("The selected image does not contain valid encryption metadata.")

    offset = pixel_data_length + METADATA_HEADER_SIZE
    iv = image_bytes[offset : offset + iv_length] if iv_length > 0 else None
    offset += iv_length
    ciphertext = (
        image_bytes[:pixel_data_length] + image_bytes[offset : offset + extra_padding]
    )

    return EncryptedImagePackage(original_width, original_height, iv, ciphertext)
