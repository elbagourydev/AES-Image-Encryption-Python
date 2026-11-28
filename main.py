"""PyQt6 desktop GUI for AES-128/192/256 image encryption and decryption."""

import sys
from pathlib import Path

from PIL import Image
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QImage, QPixmap
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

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

PREVIEW_BOX_SIZE = 320
PREVIEW_FIT_SIZE = 310

STYLESHEET = """
QMainWindow, QWidget#rootWidget {
    background-color: #f4f6f9;
    color: #1e293b;
    font-size: 13px;
}
QFrame#headerBar {
    background-color: #ffffff;
    border-bottom: 1px solid #dce1e7;
}
QFrame#footerBar {
    background-color: #ffffff;
    border-top: 1px solid #dce1e7;
}
QFrame#imageCard {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
}
QLabel#previewBox {
    background-color: #f8fafc;
    border: 1px solid #e2e8f0;
}
QLabel#titleLabel {
    font-size: 20px;
    font-weight: bold;
    color: #1e293b;
}
QLabel#cardTitle {
    font-weight: bold;
    color: #334155;
}
QLabel#boldLabel {
    font-weight: bold;
    color: #1e293b;
}
QLineEdit, QComboBox {
    background-color: #ffffff;
    color: #1e293b;
    border: 1px solid #cbd5e1;
    border-radius: 4px;
    padding: 5px 8px;
    min-height: 20px;
}
QComboBox QAbstractItemView {
    background-color: #ffffff;
    color: #1e293b;
    selection-background-color: #2563eb;
    selection-color: #ffffff;
}
QPushButton {
    background-color: #f1f5f9;
    color: #1e293b;
    border: 1px solid #cbd5e1;
    border-radius: 4px;
    padding: 6px 12px;
}
QPushButton:hover {
    background-color: #e2e8f0;
}
QPushButton#generateBtn {
    background-color: #2563eb;
    color: #ffffff;
    border: none;
    font-weight: bold;
}
QPushButton#generateBtn:hover {
    background-color: #1d4ed8;
}
QPushButton#encryptBtn {
    background-color: #16a34a;
    color: #ffffff;
    border: none;
    font-weight: bold;
}
QPushButton#encryptBtn:hover {
    background-color: #15803d;
}
QPushButton#decryptBtn {
    background-color: #d97706;
    color: #ffffff;
    border: none;
    font-weight: bold;
}
QPushButton#decryptBtn:hover {
    background-color: #b45309;
}
"""


def pil_to_pixmap(image: Image.Image) -> QPixmap:
    """Convert a PIL Image into a proportionally scaled QPixmap for preview."""
    rgb = image.convert("RGB")
    raw = rgb.tobytes("raw", "RGB")
    qimage = QImage(raw, rgb.width, rgb.height, rgb.width * 3, QImage.Format.Format_RGB888)
    return QPixmap.fromImage(qimage).scaled(
        PREVIEW_FIT_SIZE,
        PREVIEW_FIT_SIZE,
        Qt.AspectRatioMode.KeepAspectRatio,
        Qt.TransformationMode.SmoothTransformation,
    )


class MainWindow(QMainWindow):
    """Main window matching the JavaFX layout for AES image encryption/decryption."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("AES Image Encryption & Decryption")
        self.resize(860, 620)
        self.setStyleSheet(STYLESHEET)

        self.current_input_image: Image.Image | None = None
        self.current_output_image: Image.Image | None = None

        self._build_ui()

    def _build_ui(self) -> None:
        root = QWidget()
        root.setObjectName("rootWidget")
        root_layout = QVBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        root_layout.addWidget(self._build_header())
        root_layout.addLayout(self._build_center(), stretch=1)
        root_layout.addWidget(self._build_footer())

        self.setCentralWidget(root)

    def _build_header(self) -> QFrame:
        header = QFrame()
        header.setObjectName("headerBar")
        layout = QVBoxLayout(header)
        layout.setContentsMargins(20, 15, 20, 15)
        layout.setSpacing(12)

        title = QLabel("AES Image Encryption & Decryption")
        title.setObjectName("titleLabel")
        layout.addWidget(title)

        controls = QHBoxLayout()
        controls.setSpacing(10)

        mode_label = QLabel("Mode:")
        mode_label.setObjectName("boldLabel")
        controls.addWidget(mode_label)

        self.mode_combo = QComboBox()
        self.mode_combo.setFixedWidth(95)
        for mode in EncryptionMode:
            self.mode_combo.addItem(mode.value, mode)
        self.mode_combo.setCurrentIndex(0)
        controls.addWidget(self.mode_combo)

        key_size_label = QLabel("Key Size:")
        key_size_label.setObjectName("boldLabel")
        key_size_label.setContentsMargins(6, 0, 0, 0)
        controls.addWidget(key_size_label)

        self.key_size_combo = QComboBox()
        self.key_size_combo.setFixedWidth(95)
        for bits in (128, 192, 256):
            self.key_size_combo.addItem(f"{bits}-bit", bits)
        self.key_size_combo.setCurrentIndex(0)
        controls.addWidget(self.key_size_combo)

        key_label = QLabel("AES Key (Base64):")
        key_label.setObjectName("boldLabel")
        key_label.setContentsMargins(6, 0, 0, 0)
        controls.addWidget(key_label)

        self.key_input = QLineEdit()
        self.key_input.setPlaceholderText("Generate or paste AES key...")
        controls.addWidget(self.key_input, stretch=1)

        gen_btn = QPushButton("Generate Key")
        gen_btn.setObjectName("generateBtn")
        gen_btn.clicked.connect(self.on_generate_key)
        controls.addWidget(gen_btn)

        save_key_btn = QPushButton("Save Key")
        save_key_btn.clicked.connect(self.on_save_key)
        controls.addWidget(save_key_btn)

        load_key_btn = QPushButton("Load Key")
        load_key_btn.clicked.connect(self.on_load_key)
        controls.addWidget(load_key_btn)

        layout.addLayout(controls)
        return header

    def _build_center(self) -> QHBoxLayout:
        center = QHBoxLayout()
        center.setContentsMargins(20, 20, 20, 20)
        center.setSpacing(25)
        center.setAlignment(Qt.AlignmentFlag.AlignCenter)

        input_card, self.input_preview = self._create_image_card(
            "Input Image (Plaintext / Ciphertext)",
            "Select Image...",
            self.on_select_image,
        )
        output_card, self.output_preview = self._create_image_card(
            "Output Image (Result)",
            "Save Output Image...",
            self.on_save_output_image,
        )

        center.addWidget(input_card)
        center.addWidget(output_card)
        return center

    def _create_image_card(
        self, title_text: str, button_text: str, callback
    ) -> tuple[QFrame, QLabel]:
        card = QFrame()
        card.setObjectName("imageCard")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(15, 15, 15, 15)
        layout.setSpacing(12)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

        title = QLabel(title_text)
        title.setObjectName("cardTitle")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(title)

        preview = QLabel()
        preview.setObjectName("previewBox")
        preview.setFixedSize(PREVIEW_BOX_SIZE, PREVIEW_BOX_SIZE)
        preview.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(preview)

        button = QPushButton(button_text)
        button.setFixedWidth(160)
        button.clicked.connect(callback)
        layout.addWidget(button, alignment=Qt.AlignmentFlag.AlignCenter)

        return card, preview

    def _build_footer(self) -> QFrame:
        footer = QFrame()
        footer.setObjectName("footerBar")
        layout = QHBoxLayout(footer)
        layout.setContentsMargins(20, 15, 20, 15)
        layout.setSpacing(15)

        encrypt_btn = QPushButton("Encrypt Image")
        encrypt_btn.setObjectName("encryptBtn")
        encrypt_btn.setFixedSize(140, 36)
        encrypt_btn.clicked.connect(self.on_encrypt_image)
        layout.addWidget(encrypt_btn)

        decrypt_btn = QPushButton("Decrypt Image")
        decrypt_btn.setObjectName("decryptBtn")
        decrypt_btn.setFixedSize(140, 36)
        decrypt_btn.clicked.connect(self.on_decrypt_image)
        layout.addWidget(decrypt_btn)

        self.status_label = QLabel("Status: Ready")
        self.status_label.setStyleSheet("color: #475569; font-weight: bold;")
        layout.addWidget(self.status_label, stretch=1)

        return footer

    def _update_status(self, message: str, is_error: bool = False) -> None:
        color = "#dc2626" if is_error else "#16a34a"
        self.status_label.setText(f"Status: {message}")
        self.status_label.setStyleSheet(f"color: {color}; font-weight: bold;")

    def _selected_mode(self) -> EncryptionMode:
        return self.mode_combo.currentData()

    def on_generate_key(self) -> None:
        try:
            key_size = self.key_size_combo.currentData()
            key = generate_key(key_size)
            self.key_input.setText(encode_key(key))
            self._update_status(f"New {key_size}-bit AES key generated.")
        except Exception as exc:
            self._update_status(f"Failed to generate key: {exc}", is_error=True)

    def on_save_key(self) -> None:
        try:
            key = decode_key(self.key_input.text())
            file_path, _ = QFileDialog.getSaveFileName(
                self, "Save AES Key", "aes_secret.key", "Key Files (*.key *.txt)"
            )
            if file_path:
                save_key_to_file(key, file_path)
                self._update_status(f"Key saved to {Path(file_path).name}")
        except Exception as exc:
            self._update_status(f"Failed to save key: {exc}", is_error=True)

    def on_load_key(self) -> None:
        try:
            file_path, _ = QFileDialog.getOpenFileName(
                self, "Load AES Key", "", "Key Files (*.key *.txt)"
            )
            if file_path:
                key = load_key_from_file(file_path)
                self.key_input.setText(encode_key(key))
                idx = self.key_size_combo.findData(len(key) * 8)
                if idx >= 0:
                    self.key_size_combo.setCurrentIndex(idx)
                self._update_status(f"Key loaded from {Path(file_path).name}")
        except Exception as exc:
            self._update_status(f"Failed to load key: {exc}", is_error=True)

    def on_select_image(self) -> None:
        try:
            file_path, _ = QFileDialog.getOpenFileName(
                self,
                "Select Image",
                "",
                "Image Files (*.png *.jpg *.jpeg *.bmp)",
            )
            if file_path:
                with Image.open(file_path) as img:
                    img.load()
                    loaded = img.copy()

                self.current_input_image = loaded
                self.input_preview.setPixmap(pil_to_pixmap(loaded))
                self.current_output_image = None
                self.output_preview.clear()

                self._update_status(
                    f"Loaded image: {Path(file_path).name} ({loaded.width}x{loaded.height})"
                )
        except Exception as exc:
            self._update_status(f"Failed to load image: {exc}", is_error=True)

    def on_save_output_image(self) -> None:
        try:
            if self.current_output_image is None:
                raise RuntimeError(
                    "No output image to save. Please encrypt or decrypt an image first."
                )
            default_name = f"output_{self._selected_mode().value}.png"
            file_path, _ = QFileDialog.getSaveFileName(
                self, "Save Output Image", default_name, "PNG Image (*.png)"
            )
            if file_path:
                target = Path(file_path)
                if target.suffix.lower() != ".png":
                    target = target.with_suffix(".png")
                self.current_output_image.save(target, format="PNG")
                self._update_status(f"Output image saved to {target.name}")
        except Exception as exc:
            self._update_status(f"Failed to save image: {exc}", is_error=True)

    # Encrypts the loaded input image using the selected AES mode and key
    def on_encrypt_image(self) -> None:
        try:
            if self.current_input_image is None:
                raise RuntimeError("Please select an image first.")
            key = decode_key(self.key_input.text())  # Decode and validate Base64 AES key
            mode = self._selected_mode()
            iv = generate_iv() if mode.iv_required else None  # Fresh 16-byte IV for CBC/CTR

            plain_pixels = extract_bgr_bytes(self.current_input_image)  # Extract raw 24-bit BGR bytes
            ciphertext = encrypt_bytes(plain_pixels, key, mode, iv)  # Encrypt pixel bytes with AES
            self.current_output_image = pack_encrypted_image(  # Pack ciphertext + metadata row into PNG-ready image
                self.current_input_image.width,
                self.current_input_image.height,
                ciphertext,
                iv,
            )
            self.output_preview.setPixmap(pil_to_pixmap(self.current_output_image))
            self._update_status(
                f"Image encrypted successfully using AES-{mode.value}."
            )
        except Exception as exc:
            self._update_status(f"Encryption failed: {exc}", is_error=True)

    # Decrypts the loaded encrypted image using the embedded metadata and selected mode/key
    def on_decrypt_image(self) -> None:
        try:
            if self.current_input_image is None:
                raise RuntimeError("Please select an encrypted image first.")
            key = decode_key(self.key_input.text())  # Decode and validate Base64 AES key
            mode = self._selected_mode()

            pkg = unpack_encrypted_image(self.current_input_image)  # Unpack original size, IV, and full ciphertext
            decrypted_pixels = decrypt_bytes(pkg.ciphertext, key, mode, pkg.iv)  # Decrypt back to raw BGR pixels
            self.current_output_image = rebuild_plain_image(  # Reconstruct original image from decrypted BGR bytes
                pkg.original_width, pkg.original_height, decrypted_pixels
            )
            self.output_preview.setPixmap(pil_to_pixmap(self.current_output_image))
            self._update_status(
                f"Image decrypted successfully using AES-{mode.value}."
            )
        except Exception as exc:
            self._update_status(f"Decryption failed: {exc}", is_error=True)


def main() -> None:
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
