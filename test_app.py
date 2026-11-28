"""Unit and GUI verification tests for the AES Image Encryption Python app."""

import os
import tempfile
import unittest
from pathlib import Path

from PIL import Image

from aes_crypto import (
    EncryptionMode,
    decode_key,
    decrypt_bytes,
    encode_key,
    encrypt_bytes,
    generate_iv,
    generate_key,
    load_key_from_file,
    save_key_to_file,
)
from image_processor import (
    extract_bgr_bytes,
    pack_encrypted_image,
    rebuild_plain_image,
    unpack_encrypted_image,
)


class TestAesCrypto(unittest.TestCase):
    def test_key_generation_and_roundtrip(self) -> None:
        for bits, expected_len in ((128, 16), (192, 24), (256, 32)):
            key = generate_key(bits)
            self.assertEqual(len(key), expected_len)
            self.assertEqual(decode_key(encode_key(key)), key)

    def test_invalid_key_rejected(self) -> None:
        with self.assertRaises(ValueError):
            generate_key(512)
        with self.assertRaises(ValueError):
            decode_key("")
        with self.assertRaises(ValueError):
            decode_key("not-valid-base64!!!")
        with self.assertRaises(ValueError):
            decode_key(encode_key(b"short-key"))

    def test_key_file_save_and_load(self) -> None:
        key = generate_key()
        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = Path(tmpdir) / "test.key"
            save_key_to_file(key, key_path)
            self.assertEqual(load_key_from_file(key_path), key)

    def test_encrypt_decrypt_all_modes(self) -> None:
        key = generate_key()
        payload = b"hello-image-bytes-" * 7  # non-block-aligned length

        for mode in EncryptionMode:
            iv = generate_iv() if mode.iv_required else None
            ct = encrypt_bytes(payload, key, mode, iv)
            pt = decrypt_bytes(ct, key, mode, iv)
            self.assertEqual(pt, payload, f"Roundtrip failed for {mode}")


class TestImageProcessor(unittest.TestCase):
    def _sample_image(self, mode: str = "RGB", size: tuple[int, int] = (32, 24)) -> Image.Image:
        img = Image.new(mode, size)
        pixels = img.load()
        for y in range(size[1]):
            for x in range(size[0]):
                if mode == "RGBA":
                    pixels[x, y] = ((x * 7) % 256, (y * 11) % 256, (x + y) % 256, 200)
                else:
                    pixels[x, y] = ((x * 7) % 256, (y * 11) % 256, (x + y) % 256)
        return img

    def test_full_image_roundtrip_across_modes_and_png_save(self) -> None:
        key = generate_key()
        plain = self._sample_image("RGB", (25, 19))
        expected_bgr = extract_bgr_bytes(plain)

        with tempfile.TemporaryDirectory() as tmpdir:
            for mode in EncryptionMode:
                iv = generate_iv() if mode.iv_required else None
                ct = encrypt_bytes(expected_bgr, key, mode, iv)
                packed = pack_encrypted_image(plain.width, plain.height, ct, iv)
                self.assertEqual(packed.size, (plain.width, plain.height + 1))

                out_path = Path(tmpdir) / f"enc_{mode.value}.png"
                packed.save(out_path, format="PNG")

                with Image.open(out_path) as reloaded:
                    reloaded.load()
                    pkg = unpack_encrypted_image(reloaded)

                decrypted = decrypt_bytes(pkg.ciphertext, key, mode, pkg.iv)
                restored = rebuild_plain_image(pkg.original_width, pkg.original_height, decrypted)
                self.assertEqual(extract_bgr_bytes(restored), expected_bgr)

    def test_rgba_image_supported(self) -> None:
        key = generate_key()
        plain = self._sample_image("RGBA", (20, 15))
        bgr = extract_bgr_bytes(plain)
        iv = generate_iv()
        ct = encrypt_bytes(bgr, key, EncryptionMode.CBC, iv)
        packed = pack_encrypted_image(plain.width, plain.height, ct, iv)
        pkg = unpack_encrypted_image(packed)
        restored = rebuild_plain_image(
            pkg.original_width,
            pkg.original_height,
            decrypt_bytes(pkg.ciphertext, key, EncryptionMode.CBC, pkg.iv),
        )
        self.assertEqual(extract_bgr_bytes(restored), bgr)

    def test_rejects_unencrypted_and_narrow_images(self) -> None:
        plain = self._sample_image("RGB", (32, 24))
        with self.assertRaises(ValueError):
            unpack_encrypted_image(plain)

        narrow = self._sample_image("RGB", (4, 10))  # 4 * 3 = 12 bytes < header + IV
        key = generate_key()
        iv = generate_iv()
        ct = encrypt_bytes(extract_bgr_bytes(narrow), key, EncryptionMode.CBC, iv)
        with self.assertRaises(ValueError):
            pack_encrypted_image(narrow.width, narrow.height, ct, iv)

    def test_wrong_key_fails_decryption(self) -> None:
        key1 = generate_key()
        key2 = generate_key()
        plain = self._sample_image("RGB", (24, 24))
        iv = generate_iv()
        ct = encrypt_bytes(extract_bgr_bytes(plain), key1, EncryptionMode.CBC, iv)
        packed = pack_encrypted_image(plain.width, plain.height, ct, iv)
        pkg = unpack_encrypted_image(packed)
        with self.assertRaises(ValueError):
            decrypt_bytes(pkg.ciphertext, key2, EncryptionMode.CBC, pkg.iv)


class TestGuiWorkflow(unittest.TestCase):
    def test_gui_controls_and_encrypt_decrypt_cycle(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication
        from main import MainWindow

        app = QApplication.instance() or QApplication([])
        window = MainWindow()
        self.assertEqual(window.windowTitle(), "AES Image Encryption & Decryption")
        self.assertEqual(window.mode_combo.currentText(), "ECB")

        # Generate keys across 128, 192, and 256-bit options
        self.assertEqual(window.key_size_combo.currentData(), 128)
        for bits, expected_bytes in ((128, 16), (192, 24), (256, 32)):
            window.key_size_combo.setCurrentIndex(window.key_size_combo.findData(bits))
            window.on_generate_key()
            self.assertEqual(len(decode_key(window.key_input.text())), expected_bytes)
            self.assertIn(f"New {bits}-bit AES key generated.", window.status_label.text())

        # Load input image directly and run CBC encrypt -> decrypt
        window.mode_combo.setCurrentText("CBC")
        plain = Image.new("RGB", (30, 20), (12, 34, 56))
        window.current_input_image = plain
        window.on_encrypt_image()
        self.assertIsNotNone(window.current_output_image)
        self.assertEqual(window.current_output_image.size, (30, 21))
        self.assertIn("AES-CBC", window.status_label.text())

        # Feed encrypted output back as input and decrypt
        window.current_input_image = window.current_output_image
        window.on_decrypt_image()
        self.assertIsNotNone(window.current_output_image)
        self.assertEqual(window.current_output_image.size, (30, 20))
        self.assertEqual(extract_bgr_bytes(window.current_output_image), extract_bgr_bytes(plain))
        app.processEvents()


if __name__ == "__main__":
    unittest.main()
