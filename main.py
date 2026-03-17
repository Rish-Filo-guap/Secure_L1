import random
import struct
import math
from typing import Tuple, List, Union
from tables import *
from des import DES



# --- Вспомогательные функции для работы с битами ---

def str_to_bitlist(s: str) -> List[int]:
    """Преобразует строку (8 байт) в список битов (64 бита)."""
    if len(s) != 8:
        # Дополняем пробелами до 8 символов, если строка короче
        s = s.ljust(8, ' ')
    bits = []
    for char in s:
        char_bits = [(char >> i) & 1 for i in range(7, -1, -1)]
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



# --- Статистические тесты ---

def correlation_coefficient(x_bits: List[int], y_bits: List[int]) -> float:
    """
    Вычисляет коэффициент корреляции Пирсона между двумя битовыми последовательностями.
    """
    if len(x_bits) != len(y_bits):
        raise ValueError("Последовательности должны быть одинаковой длины")

    n = len(x_bits)
    if n == 0:
        return 0.0

    sum_x = sum(x_bits)
    sum_y = sum(y_bits)
    sum_xy = sum(x * y for x, y in zip(x_bits, y_bits))
    sum_x2 = sum(x * x for x in x_bits)
    sum_y2 = sum(y * y for y in y_bits)

    numerator = n * sum_xy - sum_x * sum_y
    denominator = math.sqrt((n * sum_x2 - sum_x**2) * (n * sum_y2 - sum_y**2))

    if denominator == 0:
        return 0.0
    return numerator / denominator

def bit_distribution_test(data: Union[str, List[int]], description: str = "Выходной поток") -> Tuple[float, float]:
    """
    Оценивает распределение '0' и '1' в битовом потоке.
    Возвращает частоту нулей и единиц.
    """
    if isinstance(data, str):
        # Преобразуем строку в биты
        bits = []
        for char in data:
            char_bits = [(char >> i) & 1 for i in range(7, -1, -1)]
            bits.extend(char_bits)
    else:
        bits = data

    total_bits = len(bits)
    if total_bits == 0:
        return 0.0, 0.0

    ones = sum(bits)
    zeros = total_bits - ones

    freq_zeros = zeros / total_bits
    freq_ones = ones / total_bits

    print(f"\n--- {description} ---")
    print(f"Всего бит: {total_bits}")
    print(f"Количество '0': {zeros} ({freq_zeros:.4f})")
    print(f"Количество '1': {ones} ({freq_ones:.4f})")
    print(f"Отклонение от 50%: {abs(freq_ones - 0.5):.4f}")

    return freq_zeros, freq_ones


# --- Интерактивный интерфейс ---

def main():
    print("=" * 60)
    print("Реализация алгоритма шифрования DES (Вариант 6)")
    print("=" * 60)

    # Выбор режима
    while True:
        print("\nВыберите режим:")
        print("1. Шифрование")
        print("2. Дешифрование")
        print("3. Статистические тесты")
        print("4. Выход")
        choice = input("Ваш выбор (1-4): ").strip()

        if choice == '4':
            print("Выход из программы.")
            break

        if choice not in ['1', '2', '3']:
            print("Неверный выбор. Пожалуйста, введите 1, 2, 3 или 4.")
            continue

        # Работа с ключом
        key_choice = input("\nВвести ключ вручную (8 символов) или сгенерировать? (в/г): ").strip().lower()
        des = None

        if key_choice == 'в':
            key_str = input("Введите ключ (ровно 8 символов): ")
            if len(key_str) != 8:
                print("Ошибка: ключ должен быть ровно 8 символов. Будет сгенерирован случайный ключ.")
                des = DES()
                print(f"Сгенерированный ключ: '{des.get_key()}'")
            else:
                try:
                    des = DES(key_str)
                    print(f"Используется ключ: '{des.get_key()}'")
                except ValueError as e:
                    print(f"Ошибка: {e}. Будет сгенерирован случайный ключ.")
                    des = DES()
                    print(f"Сгенерированный ключ: '{des.get_key()}'")
        else:
            des = DES()
            print(f"Сгенерированный случайный ключ: '{des.get_key()}'")

        if choice == '1':
            # Шифрование
            plaintext = input("\nВведите текст для шифрования: ")
            ciphertext = des.encrypt(plaintext)
            print(f"\nЗашифрованный текст (в байтах): {repr(ciphertext)}")
            # Попытка показать в hex для наглядности
            try:
                print(f"Зашифрованный текст (hex): {ciphertext.encode('latin-1').hex()}")
            except:
                pass

        elif choice == '2':
            # Дешифрование
            ciphertext = input("\nВведите текст для дешифрования (строка, возможно с непечатными символами): ")
            try:
                plaintext = des.decrypt(ciphertext)
                print(f"\nРасшифрованный текст: '{plaintext}'")
            except Exception as e:
                print(f"Ошибка при дешифровании: {e}")

        elif choice == '3':
            # Статистические тесты
            print("\n--- Статистические тесты DES ---")

            # Используем стандартный тестовый текст побольше для статистики
            test_plaintext = (
                "Lorem ipsum dolor sit amet, consectetur adipiscing elit. "
                "Sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. "
                "Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris."
            )
            print(f"\nТестовый текст ({len(test_plaintext)} символов):")
            print(test_plaintext[:100] + "..." if len(test_plaintext) > 100 else test_plaintext)

            # Шифруем
            ciphertext = des.encrypt(test_plaintext)

            # 1. Распределение 0 и 1 в выходном потоке
            print("\n" + "=" * 40)
            print("ТЕСТ 1: Распределение бит в выходном потоке")
            print("=" * 40)
            freq0, freq1 = bit_distribution_test(ciphertext, "Зашифрованный текст")

            # Интерпретация
            print("\nИнтерпретация:")
            if abs(freq1 - 0.5) < 0.01:
                print("✓ Распределение близко к идеальному 50/50. Шифр обладает хорошей статистической случайностью.")
            elif abs(freq1 - 0.5) < 0.05:
                print("✓ Распределение приемлемое, небольшое отклонение от 50/50.")
            else:
                print("✗ Значительное отклонение от равномерного распределения. Возможны проблемы с реализацией или недостаточно данных.")

            # 2. Коэффициент корреляции между входным и выходным потоками
            print("\n" + "=" * 40)
            print("ТЕСТ 2: Коэффициент корреляции (входной/выходной поток)")
            print("=" * 40)

            # Преобразуем входной и выходной тексты в битовые последовательности
            plain_bits = []
            for char in test_plaintext:
                plain_bits.extend([(ord(char) >> i) & 1 for i in range(7, -1, -1)])

            cipher_bits = []
            for char in ciphertext:
                cipher_bits.extend([(ord(char) >> i) & 1 for i in range(7, -1, -1)])

            # Обрезаем до одинаковой длины (выходной может быть длиннее из-за дополнения)
            min_len = min(len(plain_bits), len(cipher_bits))
            plain_bits = plain_bits[:min_len]
            cipher_bits = cipher_bits[:min_len]

            corr = correlation_coefficient(plain_bits, cipher_bits)
            print(f"Коэффициент корреляции Пирсона: {corr:.6f}")

            # Интерпретация
            print("\nИнтерпретация:")
            if abs(corr) < 0.05:
                print("✓ Корреляция близка к нулю. Входной и выходной потоки статистически независимы (хороший результат).")
            elif abs(corr) < 0.1:
                print("✓ Слабая корреляция. Приемлемо для большинства приложений.")
            elif abs(corr) < 0.3:
                print("⚠ Умеренная корреляция. Может указывать на слабость шифра.")
            else:
                print("✗ Сильная корреляция! Шифр, вероятно, небезопасен.")

            # 3. Тест лавинного эффекта (дополнительно)
            print("\n" + "=" * 40)
            print("ТЕСТ 3: Лавинный эффект")
            print("=" * 40)

            # Изменяем один символ во входном тексте
            if len(test_plaintext) > 10:
                pos = len(test_plaintext) // 2
                modified_plain = test_plaintext[:pos] + 'X' + test_plaintext[pos+1:]
            else:
                modified_plain = test_plaintext + " "

            cipher_original = des.encrypt(test_plaintext[:56])  # Берем первые 56 символов (кратно 8)
            cipher_modified = des.encrypt(modified_plain[:56])

            # Сравниваем биты
            bits_orig = []
            for char in cipher_original:
                bits_orig.extend([(ord(char) >> i) & 1 for i in range(7, -1, -1)])

            bits_mod = []
            for char in cipher_modified:
                bits_mod.extend([(ord(char) >> i) & 1 for i in range(7, -1, -1)])

            min_len = min(len(bits_orig), len(bits_mod))
            differing_bits = sum(1 for i in range(min_len) if bits_orig[i] != bits_mod[i])
            total_bits = min_len
            avalanche_ratio = differing_bits / total_bits if total_bits > 0 else 0

            print(f"Количество различных битов: {differing_bits} из {total_bits}")
            print(f"Доля изменившихся битов: {avalanche_ratio:.4f}")

            if 0.45 <= avalanche_ratio <= 0.55:
                print("✓ Хороший лавинный эффект (около 50% бит изменились).")
            elif 0.4 <= avalanche_ratio <= 0.6:
                print("✓ Приемлемый лавинный эффект.")
            else:
                print("⚠ Лавинный эффект слабый. Шифр может быть уязвим к дифференциальному криптоанализу.")


if __name__ == "__main__":
    main()