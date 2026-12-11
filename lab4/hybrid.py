# -*- coding: utf-8 -*-
"""Гибридное шифрование: документ — AES-256-GCM, сеансовый ключ — RSA-OAEP.

Идея: асимметричный RSA умеет шифровать только короткие сообщения, а документ
бывает любого размера. Поэтому документ шифруется быстрым AES-GCM случайным
сеансовым ключом, а сам сеансовый ключ — открытым ключом получателя.
"""

import io
import json
import os
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from config import config
from keys import fingerprint


class HybridError(ValueError):
    """Ошибка гибридной схемы с понятным текстом вместо трассировки библиотеки."""


def _oaep():
    """Параметры RSA-OAEP: SHA-256 и для хэша, и для MGF1, метка пустая."""
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=config.oaep_label,
    )


def _canonical(metadata):
    """Метаданные в стабильном виде — они же служат additional authenticated data.

    AAD привязывает расшифровку к метаданным: если кто-то поменяет nonce,
    имя файла или алгоритм, тег GCM перестанет сходиться.
    """
    return json.dumps(
        metadata, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _new_session_key():
    """Случайный сеансовый ключ AES-256 из криптостойкого генератора библиотеки."""
    return AESGCM.generate_key(bit_length=8 * config.aes_key_bytes)


def _new_nonce():
    """Свой nonce на каждую операцию: 96 бит из системного генератора."""
    return os.urandom(config.aes_nonce_bytes)


@dataclass
class Package:
    """Пакет для передачи: метаданные, защищённый ключ и шифротекст с тегом."""

    metadata: dict
    encrypted_key: bytes
    ciphertext: bytes

    @property
    def tag(self):
        """Тег GCM — последние 16 байтов ciphertext.bin."""
        return self.ciphertext[-config.aes_tag_bytes:]

    @property
    def body(self):
        """Собственно шифротекст без тега."""
        return self.ciphertext[:-config.aes_tag_bytes]

    def to_zip_bytes(self):
        """Собирает ZIP-контейнер в память."""
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(
                config.metadata_name,
                json.dumps(self.metadata, ensure_ascii=False, indent=2).encode("utf-8"),
            )
            archive.writestr(config.encrypted_key_name, self.encrypted_key)
            archive.writestr(config.ciphertext_name, self.ciphertext)
        return buffer.getvalue()

    def write(self, path):
        """Сохраняет пакет на диск."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self.to_zip_bytes())
        return path

    @classmethod
    def from_zip_bytes(cls, data):
        """Разбирает ZIP-контейнер, проверяя, что все части на месте."""
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                names = set(archive.namelist())
                required = {
                    config.metadata_name,
                    config.encrypted_key_name,
                    config.ciphertext_name,
                }
                missing = required - names
                if missing:
                    raise HybridError(
                        "В пакете нет обязательных файлов: " + ", ".join(sorted(missing))
                    )
                try:
                    metadata = json.loads(
                        archive.read(config.metadata_name).decode("utf-8")
                    )
                except (UnicodeDecodeError, json.JSONDecodeError) as error:
                    raise HybridError("Файл метаданных повреждён или не является JSON") from error
                return cls(
                    metadata=metadata,
                    encrypted_key=archive.read(config.encrypted_key_name),
                    ciphertext=archive.read(config.ciphertext_name),
                )
        except zipfile.BadZipFile as error:
            raise HybridError("Файл не похож на ZIP-пакет: повреждён заголовок") from error

    @classmethod
    def read(cls, path):
        """Читает пакет с диска."""
        path = Path(path)
        if not path.is_file():
            raise HybridError(f"Пакет не найден: {path}")
        return cls.from_zip_bytes(path.read_bytes())


def encrypt_bytes(data, public_key, filename="document.bin", expose_session_key=False):
    """Шифрует произвольные байты открытым ключом получателя.

    expose_session_key нужен только демонстрации: чтобы показать, что сеансовый
    ключ в пакет не попадает. В обычной работе ключ наружу не отдаётся.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("Данные должны быть набором байтов")

    session_key = _new_session_key()
    nonce = _new_nonce()
    metadata = {
        "version": config.package_version,
        "algorithms": {"key": "RSA-OAEP-SHA256", "document": "AES-256-GCM"},
        "nonce": nonce.hex(),
        "tag_length": config.aes_tag_bytes,
        "filename": Path(filename).name,
        "size": len(data),
        "sha256": sha256(bytes(data)).hexdigest(),
        "public_key_fingerprint": fingerprint(public_key),
        "created": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    }

    ciphertext = AESGCM(session_key).encrypt(nonce, bytes(data), _canonical(metadata))
    encrypted_key = public_key.encrypt(session_key, _oaep())
    package = Package(metadata=metadata, encrypted_key=encrypted_key, ciphertext=ciphertext)

    if expose_session_key:
        return package, session_key
    return package


def decrypt_package(package, private_key):
    """Восстанавливает исходные байты: RSA-OAEP снимает защиту ключа, AES-GCM — документа."""
    metadata = package.metadata
    version = metadata.get("version")
    if version != config.package_version:
        raise HybridError(
            f"Версия пакета {version!r} не поддерживается (ожидается {config.package_version})"
        )

    own_fingerprint = fingerprint(private_key.public_key())
    package_fingerprint = metadata.get("public_key_fingerprint", "")
    if package_fingerprint != own_fingerprint:
        raise HybridError(
            "Пакет собран для другого открытого ключа: "
            f"в метаданных {package_fingerprint[:16]}…, у этого закрытого ключа {own_fingerprint[:16]}…"
        )

    try:
        session_key = private_key.decrypt(package.encrypted_key, _oaep())
    except ValueError as error:
        raise HybridError(
            "Не удалось расшифровать сеансовый ключ: пакет предназначен другому "
            "получателю или файл encrypted_key.bin повреждён"
        ) from error

    if len(session_key) != config.aes_key_bytes:
        raise HybridError("Расшифрованный сеансовый ключ имеет неверную длину")

    try:
        nonce = bytes.fromhex(metadata.get("nonce", ""))
    except ValueError as error:
        raise HybridError("Поле nonce в метаданных не является hex-строкой") from error
    if len(nonce) != config.aes_nonce_bytes:
        raise HybridError(
            f"Nonce должен занимать {config.aes_nonce_bytes} байтов, "
            f"в метаданных {len(nonce)}"
        )

    try:
        plaintext = AESGCM(session_key).decrypt(
            nonce, package.ciphertext, _canonical(metadata)
        )
    except InvalidTag as error:
        raise HybridError(
            "Тег аутентификации GCM не совпал: шифротекст или метаданные изменены, "
            "документ не восстановлен"
        ) from error

    expected_size = metadata.get("size")
    if isinstance(expected_size, int) and len(plaintext) != expected_size:
        raise HybridError(
            f"Размер восстановленных данных {len(plaintext)} не совпадает с заявленным {expected_size}"
        )

    expected_hash = metadata.get("sha256")
    if expected_hash and sha256(plaintext).hexdigest() != expected_hash:
        raise HybridError("Контрольная сумма SHA-256 восстановленного файла не совпала")

    return plaintext


def encrypt_file(source, package_path, public_key):
    """Читает документ как байты, шифрует и сохраняет пакет."""
    source = Path(source)
    if not source.is_file():
        raise HybridError(f"Документ не найден: {source}")
    package = encrypt_bytes(source.read_bytes(), public_key, source.name)
    package.write(package_path)
    return package


def decrypt_file(package_path, destination, private_key):
    """Восстанавливает документ из пакета. Файл пишется только после проверки тега."""
    package = Package.read(package_path)
    plaintext = decrypt_package(package, private_key)

    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(plaintext)
    return plaintext


if __name__ == "__main__":
    from keys import generate_key_pair, save_private_key, save_public_key

    directory = Path(__file__).parent / "keys"
    private_key = generate_key_pair()
    save_public_key(private_key.public_key(), directory / config.public_key_name)
    save_private_key(private_key, directory / config.private_key_name, config.demo_password)

    document = "Совершенно секретный документ для проверки гибридной схемы.".encode("utf-8")
    bundle = encrypt_bytes(document, private_key.public_key(), "demo.txt")
    bundle.write(Path(__file__).parent / "demo_package.zip")

    restored = decrypt_package(bundle, private_key)
    print("Гибридное шифрование")
    print("документ        :", len(document), "байтов")
    print("шифротекст+тег  :", len(bundle.ciphertext), "байтов")
    print("защищённый ключ :", len(bundle.encrypted_key), "байтов")
    print("восстановлено   :", "да" if restored == document else "нет")
