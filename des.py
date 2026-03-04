import random
import struct
import math
from typing import Tuple, List, Union
from tables import *
# --- Основной класс DES ---

class DES:
    def __init__(self, key: Union[str, bytes, None] = None):
        """
        Инициализация DES с ключом.
        Ключ может быть строкой (8 символов) или байтами (8 байт).
        Если ключ не указан, генерируется случайный.
        """
        if key is None:
            self.key = self.generate_key()
        elif isinstance(key, str):
            if len(key) != 8:
                raise ValueError("Ключ должен быть строкой из 8 символов")
            self.key = key
        elif isinstance(key, bytes):
            if len(key) != 8:
                raise ValueError("Ключ должен быть 8 байт")
            self.key = key.decode('latin-1')
        else:
            raise TypeError("Ключ должен быть строкой, байтами или None")

        # Преобразуем ключ в биты и генерируем раундовые ключи
        self.key_bits = str_to_bitlist(self.key)
        self.round_keys = generate_round_keys(self.key_bits)

    @staticmethod
    def generate_key() -> str:
        """Генерирует случайный 8-символьный ключ (печатные символы ASCII)."""
        # Генерируем 8 случайных байт и преобразуем в строку
        key_bytes = bytes([random.randint(32, 126) for _ in range(8)])
        return key_bytes.decode('latin-1')

    def encrypt(self, plaintext: str) -> str:
        """
        Шифрует строку произвольной длины (дополняется до длины, кратной 8).
        Возвращает зашифрованную строку.
        """
        # Дополнение PKCS#7 до длины, кратной 8
        pad_len = 8 - (len(plaintext) % 8)
        padded_text = plaintext + chr(pad_len) * pad_len

        ciphertext = ""
        for i in range(0, len(padded_text), 8):
            block = padded_text[i:i+8]
            block_bits = str_to_bitlist(block)
            encrypted_bits = des_block(block_bits, self.round_keys, decrypt=False)
            encrypted_block = bitlist_to_str(encrypted_bits)
            ciphertext += encrypted_block

        return ciphertext

    def decrypt(self, ciphertext: str) -> str:
        """
        Дешифрует строку (должна иметь длину, кратную 8).
        Удаляет дополнение PKCS#7.
        """
        if len(ciphertext) % 8 != 0:
            raise ValueError("Длина зашифрованного текста должна быть кратна 8")

        plaintext_padded = ""
        for i in range(0, len(ciphertext), 8):
            block = ciphertext[i:i+8]
            block_bits = str_to_bitlist(block)
            decrypted_bits = des_block(block_bits, self.round_keys, decrypt=True)
            decrypted_block = bitlist_to_str(decrypted_bits)
            plaintext_padded += decrypted_block

        # Удаление дополнения PKCS#7
        pad_len = ord(plaintext_padded[-1])
        if pad_len < 1 or pad_len > 8:
            # Если дополнение некорректно, возвращаем как есть
            return plaintext_padded
        return plaintext_padded[:-pad_len]

    def get_key(self) -> str:
        """Возвращает текущий ключ."""
        return self.key
