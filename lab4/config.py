# -*- coding: utf-8 -*-
"""Параметры гибридной схемы: RSA-OAEP для ключа и AES-256-GCM для документа."""


class LabConfig:
    """Все параметры в одном месте, чтобы их было видно на защите."""

    # --- RSA: защита сеансового ключа ---
    rsa_key_bits = 3072          # методичка требует не меньше 2048
    rsa_public_exponent = 65537
    oaep_hash = "SHA-256"        # и для OAEP, и для MGF1
    oaep_label = b""             # метка OAEP по умолчанию пустая

    # --- AES-GCM: шифрование документа ---
    aes_key_bytes = 32           # 256 бит
    aes_nonce_bytes = 12         # 96 бит
    aes_tag_bytes = 16           # 128 бит

    # --- формат пакета ---
    package_version = 1
    metadata_name = "metadata.json"
    encrypted_key_name = "encrypted_key.bin"
    ciphertext_name = "ciphertext.bin"

    # --- файлы ключей ---
    public_key_name = "receiver_public.pem"
    private_key_name = "receiver_private.pem"

    # --- демонстрация: пароль для закрытого ключа ---
    demo_password = "hybrid-lab-demo"
    min_password_bytes = 8


config = LabConfig()
