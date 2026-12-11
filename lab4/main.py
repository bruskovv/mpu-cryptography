# -*- coding: utf-8 -*-
"""ЛР4: гибридное шифрование документа (AES-256-GCM + RSA-OAEP).

Запуск без аргументов — демонстрация всех тестов из методички.
Подкоманды — обычная работа с файлами: genkeys, encrypt, decrypt.
"""

import argparse
import hashlib
import json
import os
import shutil
import sys
import zipfile
from pathlib import Path

import keys as keymod
from config import config
from hybrid import (HybridError, Package, decrypt_file, decrypt_package,
                    encrypt_bytes, encrypt_file)

LAB = Path(__file__).parent
KEYDIR = LAB / "keys"
TESTDATA = LAB / "testdata"
WORKDIR = LAB / "demo_work"
SAMPLE = TESTDATA / "sample_document.txt"

SAMPLE_TEXT = """Гибридное шифрование: документ защищается симметричным AES-256-GCM,
а сеансовый ключ передаётся получателю под защитой RSA-OAEP.

В этом документе есть маркер МАРКЕР-СЕКРЕТА-12345 — по нему видно, что в пакете
нет открытого текста. Файл используется в демонстрации положительного теста,
теста с изменением байтов, теста с чужим ключом и теста повторного шифрования.
"""

PASSED = []


def title(text):
    print()
    print("=" * 78)
    print(text)
    print("=" * 78)


def step(text):
    print()
    print(f"-- {text}")


def check(label, condition, detail=""):
    """Печатает результат проверки и запоминает его для итоговой таблицы."""
    mark = "OK  " if condition else "FAIL"
    PASSED.append(bool(condition))
    tail = f"   {detail}" if detail else ""
    print(f"  [{mark}] {label}{tail}")
    return condition


def short(value, length=16):
    text = value if isinstance(value, str) else value.hex()
    return text[:length] + "…" if len(text) > length else text


def expect_error(label, action, fragment):
    """Ждёт понятную ошибку: без неё тест провален."""
    try:
        action()
    except HybridError as error:
        message = str(error)
        ok = fragment.lower() in message.lower()
        check(label, ok, f"{message[:70]}")
        return message
    except Exception as error:  # noqa: BLE001 — в демо хотим увидеть любой сбой
        check(label, False, f"неожиданная ошибка {type(error).__name__}: {error}")
        return ""
    check(label, False, "ошибки не было, документ расшифровался")
    return ""


def ensure_sample():
    """Тестовый документ лежит в репозитории; если его нет — создаём."""
    if not SAMPLE.is_file():
        TESTDATA.mkdir(parents=True, exist_ok=True)
        SAMPLE.write_text(SAMPLE_TEXT, encoding="utf-8")
    return SAMPLE


def make_keys(directory, password, name="получателя"):
    """Создаёт пару, сохраняет оба ключа и возвращает (закрытый, открытый)."""
    private_key = keymod.generate_key_pair()
    public_path = directory / config.public_key_name
    private_path = directory / config.private_key_name
    keymod.save_public_key(private_key.public_key(), public_path)
    keymod.save_private_key(private_key, private_path, password)
    print(f"  ключи {name}: {private_key.key_size} бит, отпечаток "
          f"{short(keymod.fingerprint(private_key.public_key()), 16)}")
    return private_path, public_path


def demo():
    password = config.demo_password
    if WORKDIR.exists():
        shutil.rmtree(WORKDIR)
    WORKDIR.mkdir(parents=True)

    # ---------------------------------------------------------------- ключи --
    title("1. Подготовка ключей получателя (RSA-OAEP, PEM)")
    private_path, public_path = make_keys(KEYDIR, password)
    print(f"  открытый ключ : {public_path.relative_to(LAB)} (передаётся отправителю)")
    print(f"  закрытый ключ : {private_path.relative_to(LAB)} (хранится отдельно, под паролем)")

    public_key = keymod.load_public_key(public_path)
    private_key = keymod.load_private_key(private_path, password)
    check("открытый ключ загружен отправителем", public_key.key_size == config.rsa_key_bits,
          f"{public_key.key_size} бит")
    check("закрытый ключ открывается паролем получателя",
          keymod.fingerprint(private_key.public_key()) == keymod.fingerprint(public_key))

    # ------------------------------------------------------ положительный ---
    title("2. Положительный тест: документ -> пакет -> документ")
    document = ensure_sample().read_bytes()
    source_hash = hashlib.sha256(document).hexdigest()
    package_path = WORKDIR / "package.zip"
    package = encrypt_file(ensure_sample(), package_path, public_key)

    print(f"  исходный файл   : {SAMPLE.name}, {len(document)} байтов, SHA-256 {source_hash[:32]}…")
    print(f"  nonce           : {package.metadata['nonce']}")
    print(f"  тег GCM         : {len(package.tag)} байтов, шифротекст {len(package.body)} байтов")
    print(f"  пакет           : {package_path.name}, {package_path.stat().st_size} байтов")
    print(f"  защищённый ключ : {len(package.encrypted_key)} байтов")

    restored_path = WORKDIR / "restored.txt"
    restored = decrypt_file(package_path, restored_path, private_key)
    check("документ восстановлен", restored_path.is_file())
    check("совпал побайтно", restored == document)
    check("совпала SHA-256", hashlib.sha256(restored).hexdigest() == source_hash,
          short(hashlib.sha256(restored).hexdigest(), 32))

    # --------------------------------------------------------- бинарный -----
    step("Тот же путь для произвольного бинарного файла (128 КиБ)")
    binary = os.urandom(128 * 1024)
    binary_package = encrypt_bytes(binary, public_key, "random.bin")
    binary_package.write(WORKDIR / "binary_package.zip")
    binary_restored = decrypt_package(binary_package, private_key)
    check("бинарные данные восстановлены", binary_restored == binary,
          f"{len(binary)} байтов")

    # --------------------------------------------- изменение шифротекста ---
    title("3. Тест с изменением данных (ожидается ошибка GCM)")
    broken = Package(package.metadata, package.encrypted_key, package.ciphertext)
    broken.ciphertext = bytearray(broken.ciphertext)
    broken.ciphertext[10] ^= 0xFF
    broken.ciphertext = bytes(broken.ciphertext)
    broken_path = broken.write(WORKDIR / "tampered_ciphertext.zip")
    out_path = WORKDIR / "restored_tampered.txt"
    expect_error("изменённый байт шифротекста обнаружен",
                 lambda: decrypt_file(broken_path, out_path, private_key), "тег")
    check("файл с мусором не создан", not out_path.exists())

    changed_meta = Package(package.metadata, package.encrypted_key, package.ciphertext)
    nonce = changed_meta.metadata["nonce"]
    changed_meta.metadata["nonce"] = nonce[:-2] + ("00" if nonce[-2:] != "00" else "01")
    changed_meta.write(WORKDIR / "tampered_metadata.zip")
    expect_error("подмена nonce в метаданных обнаружена",
                 lambda: decrypt_file(WORKDIR / "tampered_metadata.zip",
                                      WORKDIR / "restored_meta.txt", private_key), "тег")

    changed_key = Package(package.metadata, package.encrypted_key, package.ciphertext)
    changed_key.encrypted_key = bytes([changed_key.encrypted_key[0] ^ 0x01]) + changed_key.encrypted_key[1:]
    changed_key.write(WORKDIR / "tampered_key.zip")
    expect_error("повреждение защищённого ключа обнаружено",
                 lambda: decrypt_file(WORKDIR / "tampered_key.zip",
                                      WORKDIR / "restored_key.txt", private_key), "ключ")

    # ------------------------------------------------------- чужой ключ -----
    title("4. Тест с неверным ключом (чужая пара RSA)")
    intruder_dir = WORKDIR / "intruder"
    intruder_private_path, _ = make_keys(intruder_dir, password, "чужие")
    intruder = keymod.load_private_key(intruder_private_path, password)
    expect_error("чужим ключом пакет не открывается",
                 lambda: decrypt_file(package_path, WORKDIR / "stolen.txt", intruder),
                 "другого открытого ключа")
    check("файл для чужого ключа не создан", not (WORKDIR / "stolen.txt").exists())

    # -------------------------------------------------- повторное шифр. -----
    title("5. Повторное шифрование того же документа")
    first = encrypt_bytes(document, public_key, SAMPLE.name)
    second = encrypt_bytes(document, public_key, SAMPLE.name)
    print(f"  nonce #1        : {first.metadata['nonce']}")
    print(f"  nonce #2        : {second.metadata['nonce']}")
    check("nonce разные", first.metadata["nonce"] != second.metadata["nonce"])
    check("защищённые ключи разные", first.encrypted_key != second.encrypted_key)
    check("шифротексты разные", first.ciphertext != second.ciphertext)
    check("оба пакета расшифровываются",
          decrypt_package(first, private_key) == document
          and decrypt_package(second, private_key) == document)

    # ------------------------------------------- что лежит в пакете --------
    title("6. В пакете нет открытого текста, ключа и закрытого ключа")
    marked = ("Открытый текст с маркером МАРКЕР-СЕКРЕТА-12345 внутри." * 3).encode("utf-8")
    marked_package, session_key = encrypt_bytes(
        marked, public_key, "marked.txt", expose_session_key=True
    )
    marked_package.write(WORKDIR / "marked_package.zip")
    blob = (WORKDIR / "marked_package.zip").read_bytes()
    marker = "МАРКЕР-СЕКРЕТА-12345".encode("utf-8")

    with zipfile.ZipFile(WORKDIR / "marked_package.zip") as archive:
        names = archive.namelist()
        members = {name: archive.read(name) for name in names}
    print("  файлы в пакете  :", ", ".join(names))
    check("в пакете нет файлов .pem", not any(name.endswith(".pem") for name in names))
    check("маркер открытого текста не найден ни в одном файле",
          not any(marker in data for data in members.values()))
    check("сеансовый ключ не найден ни в одном файле",
          not any(session_key in data for data in members.values()),
          f"ключ {len(session_key)} байтов")
    check("закрытый ключ не найден в пакете", b"PRIVATE KEY" not in blob)
    check("сеансовый ключ не в метаданных", "session" not in str(marked_package.metadata).lower())
    check("в метаданных нет открытого текста", marker not in json.dumps(marked_package.metadata).encode("utf-8"))

    # --------------------------------------------------------------- итог --
    total = len(PASSED)
    good = sum(PASSED)
    title(f"ИТОГ: {good} из {total} проверок пройдено")
    print(f"  рабочий каталог: {WORKDIR.relative_to(LAB)}")
    if good != total:
        print("  есть проваленные проверки — смотрите строки [FAIL] выше")
        return 1
    return 0


# --------------------------------------------------------------------------- #
# Командная строка: обычная работа с файлами
# --------------------------------------------------------------------------- #

def build_parser():
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Гибридное шифрование: AES-256-GCM для документа, RSA-OAEP для сеансового ключа",
    )
    sub = parser.add_subparsers(dest="command")

    genkeys = sub.add_parser("genkeys", help="сгенерировать пару ключей получателя")
    genkeys.add_argument("--out", default=str(KEYDIR), help="каталог для ключей")
    genkeys.add_argument("--password", default=config.demo_password,
                         help="пароль для закрытого ключа")

    sender = sub.add_parser("encrypt", help="зашифровать документ открытым ключом")
    sender.add_argument("source", help="файл документа")
    sender.add_argument("--package", required=True, help="куда сохранить пакет .zip")
    sender.add_argument("--public", required=True, help="открытый ключ получателя (PEM)")

    receiver = sub.add_parser("decrypt", help="расшифровать пакет закрытым ключом")
    receiver.add_argument("package", help="пакет .zip")
    receiver.add_argument("--out", required=True, help="куда сохранить документ")
    receiver.add_argument("--private", required=True, help="закрытый ключ (PEM)")
    receiver.add_argument("--password", default=config.demo_password,
                          help="пароль закрытого ключа")

    return parser


def run_cli(args):
    if args.command == "genkeys":
        directory = Path(args.out)
        private_key = keymod.generate_key_pair()
        public_path = keymod.save_public_key(private_key.public_key(),
                                             directory / config.public_key_name)
        private_path = keymod.save_private_key(private_key,
                                               directory / config.private_key_name,
                                               args.password)
        print(f"Размер ключа : {private_key.key_size} бит")
        print(f"Отпечаток    : {keymod.fingerprint(private_key.public_key())}")
        print(f"Открытый ключ: {public_path}")
        print(f"Закрытый ключ: {private_path} (под паролем, передавать нельзя)")
        return 0

    if args.command == "encrypt":
        try:
            public_key = keymod.load_public_key(args.public)
            package = encrypt_file(args.source, args.package, public_key)
        except ValueError as error:
            print(f"Ошибка: {error}", file=sys.stderr)
            return 2
        print(f"Документ     : {args.source}")
        print(f"Пакет        : {args.package} ({Path(args.package).stat().st_size} байтов)")
        print(f"Nonce        : {package.metadata['nonce']}")
        print(f"Отпечаток    : {package.metadata['public_key_fingerprint'][:32]}…")
        return 0

    if args.command == "decrypt":
        try:
            private_key = keymod.load_private_key(args.private, args.password)
            decrypt_file(args.package, args.out, private_key)
        except ValueError as error:
            print(f"Ошибка: {error}", file=sys.stderr)
            return 2
        print(f"Документ восстановлен: {args.out}")
        return 0

    return demo()


def main():
    parser = build_parser()
    args = parser.parse_args()
    if not args.command:
        return demo()
    return run_cli(args)


if __name__ == "__main__":
    sys.exit(main())
