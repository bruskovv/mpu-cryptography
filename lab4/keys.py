# -*- coding: utf-8 -*-
"""Ключи получателя: генерация пары RSA, сохранение и загрузка в PEM."""

from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from config import config


def _check_password(password):
    """Пароль для закрытого ключа: строка или байты, не короче восьми символов."""
    if isinstance(password, str):
        password = password.encode("utf-8")
    if not isinstance(password, (bytes, bytearray)):
        raise ValueError("Пароль должен быть строкой или набором байтов")
    if len(password) < config.min_password_bytes:
        raise ValueError(
            f"Пароль должен быть не короче {config.min_password_bytes} байтов"
        )
    return bytes(password)


def generate_key_pair(bits=None):
    """Генерирует пару RSA. Ключ по умолчанию 3072 бита, как рекомендует методичка."""
    return rsa.generate_private_key(
        public_exponent=config.rsa_public_exponent,
        key_size=bits or config.rsa_key_bits,
    )


def public_key_pem(public_key):
    """Открытый ключ в PEM: этот файл отправляется отправителю."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def private_key_pem(private_key, password):
    """Закрытый ключ в PEM, зашифрованный паролем (PKCS#8 + шифр из библиотеки)."""
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(_check_password(password)),
    )


def save_public_key(public_key, path):
    """Сохраняет открытый ключ и возвращает путь."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(public_key_pem(public_key))
    return path


def save_private_key(private_key, path, password):
    """Сохраняет закрытый ключ отдельно от пакета, под паролем."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(private_key_pem(private_key, password))
    return path


def load_public_key(path):
    """Читает открытый ключ из PEM."""
    data = Path(path).read_bytes()
    try:
        return serialization.load_pem_public_key(data)
    except ValueError as error:
        raise ValueError(f"Не удалось прочитать открытый ключ {path}: {error}") from error


def load_private_key(path, password):
    """Читает закрытый ключ из зашифрованного PEM."""
    data = Path(path).read_bytes()
    try:
        return serialization.load_pem_private_key(data, password=_check_password(password))
    except ValueError as error:
        raise ValueError(
            f"Не удалось прочитать закрытый ключ {path}: "
            "проверьте пароль и что это ключ RSA"
        ) from error


def fingerprint(public_key):
    """Отпечаток открытого ключа: SHA-256 от DER-представления, в hex.

    Нужен, чтобы получатель сразу видел, для какого ключа собран пакет.
    """
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(der)
    return digest.finalize().hex()


def key_size(public_key):
    """Размер ключа в битах — для отчёта и проверок."""
    return public_key.key_size


if __name__ == "__main__":
    from pathlib import Path as _Path

    out = _Path(__file__).parent / "keys"
    private = generate_key_pair()
    save_public_key(private.public_key(), out / config.public_key_name)
    save_private_key(private, out / config.private_key_name, config.demo_password)

    print("Пара ключей RSA создана")
    print("размер ключа   :", key_size(private.public_key()), "бит")
    print("отпечаток      :", fingerprint(private.public_key())[:32], "…")
    print("открытый ключ  :", (out / config.public_key_name).name)
    print("закрытый ключ  :", (out / config.private_key_name).name, "(под паролем)")
