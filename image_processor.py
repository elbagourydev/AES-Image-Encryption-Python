"""Image pixel extraction, reconstruction, and encrypted metadata row packing."""

import struct
from dataclasses import dataclass

from PIL import Image

BYTES_PER_PIXEL = 3
METADATA_HEADER_FORMAT = ">IB"
METADATA_HEADER_SIZE = struct.calcsize(METADATA_HEADER_FORMAT)


@dataclass(frozen=True)
class EncryptedImagePackage:
    """Unpacked metadata and ciphertext extracted from an encrypted image."""

    original_width: int
    original_height: int
    iv: bytes | None
    ciphertext: bytes


def _to_rgb(image: Image.Image) -> Image.Image:
    """Convert any PIL image to opaque RGB, compositing transparency onto black."""
    if image.mode == "RGB":
        return image
    if image.mode in ("RGBA", "LA", "PA") or "transparency" in image.info:
        rgba = image.convert("RGBA")
        canvas = Image.new("RGB", rgba.size, (0, 0, 0))
        canvas.paste(rgba, mask=rgba.getchannel("A"))
        return canvas
    return image.convert("RGB")


def extract_bgr_bytes(image: Image.Image) -> bytes:
    """Extract raw 24-bit BGR pixel bytes matching Java's TYPE_3BYTE_BGR layout."""
    if image is None:
        raise ValueError("Source image cannot be None.")
    return _to_rgb(image).tobytes("raw", "BGR")


def rebuild_plain_image(width: int, height: int, decrypted_bytes: bytes) -> Image.Image:
    """Reconstruct a PIL RGB image from decrypted 24-bit BGR pixel bytes."""
    expected_length = width * height * BYTES_PER_PIXEL
    if decrypted_bytes is None or len(decrypted_bytes) != expected_length:
        raise ValueError("Decrypted data size does not match image dimensions.")
    return Image.frombytes("RGB", (width, height), decrypted_bytes, "raw", "BGR")


def pack_encrypted_image(
    width: int, height: int, ciphertext: bytes, iv: bytes | None
) -> Image.Image:
    """Pack ciphertext pixels and a bottom metadata row into a (height + 1) image."""
    pixel_data_length = width * height * BYTES_PER_PIXEL
    extra_padding = len(ciphertext) - pixel_data_length
    if extra_padding < 0:
        raise ValueError("Ciphertext is smaller than the image pixel buffer.")

    iv_bytes = iv or b""
    metadata = (
        struct.pack(METADATA_HEADER_FORMAT, len(ciphertext), len(iv_bytes))
        + iv_bytes
        + ciphertext[pixel_data_length:]
    )
    row_bytes = width * BYTES_PER_PIXEL
    if row_bytes < len(metadata):
        raise ValueError("Image width is too small to store encryption metadata.")

    full_bytes = ciphertext[:pixel_data_length] + metadata.ljust(row_bytes, b"\x00")
    return Image.frombytes("RGB", (width, height + 1), full_bytes, "raw", "BGR")


def unpack_encrypted_image(encrypted_image: Image.Image) -> EncryptedImagePackage:
    """Read the bottom metadata row to recover original dimensions, IV, and ciphertext."""
    if encrypted_image is None or encrypted_image.height < 2:
        raise ValueError("Invalid encrypted image.")

    original_width = encrypted_image.width
    original_height = encrypted_image.height - 1
    pixel_data_length = original_width * original_height * BYTES_PER_PIXEL
    row_bytes = original_width * BYTES_PER_PIXEL

    image_bytes = extract_bgr_bytes(encrypted_image)
    cipher_length, iv_length = struct.unpack_from(
        METADATA_HEADER_FORMAT, image_bytes, pixel_data_length
    )
    extra_padding = cipher_length - pixel_data_length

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
