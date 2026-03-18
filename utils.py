from typing import Tuple, List, Union
def str_to_bitlist(s: str) -> List[int]:
    """Преобразует строку (8 байт) в список битов (64 бита)."""
    if len(s) != 8:
        # Дополняем пробелами до 8 символов, если строка короче
        s = s.ljust(8, ' ')
    bits = []
    for char in s:
        char_bits = [(ord(char) >> i) & 1 for i in range(7, -1, -1)]
        bits.extend(char_bits)
    return bits

def bitlist_to_str(bits: List[int]) -> str:
    """Преобразует список битов (64 бита) обратно в строку (8 байт)."""
    if len(bits) != 64:
        raise ValueError("Список битов должен содержать 64 элемента")
    chars = []
    for i in range(0, 64, 8):
        byte = 0
        for j in range(8):
            byte |= (bits[i + j] << (7 - j))
        chars.append(chr(byte))
    return ''.join(chars)

def int_to_bitlist(n: int, length: int) -> List[int]:
    """Преобразует целое число в список битов заданной длины."""
    return [(n >> i) & 1 for i in range(length-1, -1, -1)]

def bitlist_to_int(bits: List[int]) -> int:
    """Преобразует список битов в целое число."""
    result = 0
    for bit in bits:
        result = (result << 1) | bit
    return result
