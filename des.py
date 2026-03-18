import random
import struct
import math
from typing import Tuple, List, Union
from tables import *
from utils import *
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

    def decrypt(self, ciphertext_hex: str) -> str:
        """
        Дешифрует строку, представленную в hex-формате.
        Удаляет дополнение PKCS#7.
        """
        # Преобразуем hex-строку в байты
        try:
            ciphertext_bytes = bytes.fromhex(ciphertext_hex)
        except ValueError:
            raise ValueError("Неверный формат hex-строки")

        if len(ciphertext_bytes) % 8 != 0:
            raise ValueError("Длина зашифрованного текста должна быть кратна 8")

        plaintext_padded = ""
        for i in range(0, len(ciphertext_bytes), 8):
            block = ciphertext_bytes[i:i + 8]
            # Преобразуем байты в строку для обработки
            block_str = block.decode('latin-1')
            block_bits = str_to_bitlist(block_str)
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

# --- Генерация раундовых ключей ---

def generate_round_keys(key_bits: List[int]) -> List[List[int]]:
    """
    Генерирует 16 раундовых ключей из исходного 64-битного ключа.
    (С отбрасыванием битов четности)
    """
    # Применяем PC-1 для получения 56 бит (C0 и D0 по 28 бит)
    key_56 = permute(key_bits, PC1)
    C, D = split_list(key_56, 28)

    round_keys = []
    for shift in SHIFT_SCHEDULE:
        C = left_shift(C, shift)
        D = left_shift(D, shift)
        # Объединяем C и D и применяем PC-2 для получения 48-битного раундового ключа
        combined = C + D
        round_key = permute(combined, PC2)
        round_keys.append(round_key)

    return round_keys


# --- Вспомогательные функции для работы с битами ---

def permute(bits: List[int], table: List[int]) -> List[int]:
    """Выполняет перестановку битов согласно таблице."""
    return [bits[i-1] for i in table]

def xor_lists(a: List[int], b: List[int]) -> List[int]:
    """Побитовый XOR двух списков."""
    return [x ^ y for x, y in zip(a, b)]

def left_shift(bits: List[int], shifts: int) -> List[int]:
    """Циклический сдвиг влево."""
    shifts %= len(bits)
    return bits[shifts:] + bits[:shifts]

def split_list(bits: List[int], pos: int) -> Tuple[List[int], List[int]]:
    """Разделяет список на две части по указанной позиции."""
    return bits[:pos], bits[pos:]

def s_box_substitution(bits_48: List[int]) -> List[int]:
    """Замена 48 бит на 32 бита с помощью S-Boxes."""
    result_32 = []
    for i in range(8):
        # Берем 6 бит для текущего S-Box
        chunk = bits_48[i*6:(i+1)*6]
        # Номер строки: первый и последний бит
        row = (chunk[0] << 1) | chunk[5]
        # Номер столбца: 4 средних бита
        col = (chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4]
        # Получаем значение из S-Box (4 бита)
        val = S_BOX[i][row][col]
        # Добавляем 4 бита результата
        result_32.extend(int_to_bitlist(val, 4))
    return result_32

# --- Раундовая функция DES (Фейстеля) ---

def feistel_function(right_half: List[int], round_key: List[int]) -> List[int]:
    """Функция Фейстеля: расширение, XOR с ключом, S-Box, перестановка P."""
    # Расширение с 32 до 48 бит
    expanded = permute(right_half, E)
    # XOR с раундовым ключом
    xored = xor_lists(expanded, round_key)
    # S-Box подстановка (48 -> 32 бит)
    substituted = s_box_substitution(xored)
    # Перестановка P
    permuted = permute(substituted, P)
    return permuted


# --- Основные функции шифрования/дешифрования блока ---

def des_block(block_bits: List[int], round_keys: List[List[int]], decrypt: bool = False) -> List[int]:
    """
    Обрабатывает один 64-битный блок с использованием 16 раундов DES.
    Если decrypt=True, ключи используются в обратном порядке.
    """
    # Начальная перестановка
    block_ip = permute(block_bits, IP)
    L, R = split_list(block_ip, 32)

    # Выбор порядка ключей
    keys = round_keys[::-1] if decrypt else round_keys

    # 16 раундов
    for i in range(16):
        new_R = xor_lists(L, feistel_function(R, keys[i]))
        L = R
        R = new_R

    # Финальная перестановка (меняем L и R местами)
    final_block = permute(R + L, IP_INV)
    return final_block

