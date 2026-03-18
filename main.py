import random
import struct
import math
from typing import Tuple, List, Union
from tables import *
from des import *
from utils import *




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
            char_bits = [(ord(char) >> i) & 1 for i in range(7, -1, -1)]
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
        key_choice = input("\nСгенерировать случайный ключ? (y/n): ").strip().lower()
        des = None

        if key_choice == 'n':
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
            ciphertext = input("\nВведите текст для дешифрования (строка, в hex формате): ")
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
            test_len = 56
            test_text = test_plaintext[:test_len]
            # Изменяем один символ во входном тексте
            if len(test_text) > 10:
                pos = len(test_text) // 2
                modified_plain = test_text[:pos] + 'X' + test_text[pos+1:]
            else:
                modified_plain = test_text + " "

            cipher_original = des.encrypt(test_text[:56])  # Берем первые 56 символов (кратно 8)
            cipher_modified = des.encrypt(modified_plain[:56])
            print("\n\n\noriginal", cipher_original[:56])
            print("original", test_text[:56])
            print("modified", cipher_modified[:56])
            print("modified", modified_plain[:56])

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

            print("\n" + "=" * 40)
            print("ТЕСТ 3: Лавинный эффект (на одном блоке)")
            print("=" * 40)

            # Берем один 8-байтовый блок
            block1 = "AAAAAAAA"  # 8 символов 'A'
            block2 = "AAAAAAAB"  # Изменяем последний символ

            # Шифруем
            enc1 = des.encrypt(block1)
            enc2 = des.encrypt(block2)

            # Преобразуем в биты
            bits1 = []
            for char in enc1:
                bits1.extend([(ord(char) >> i) & 1 for i in range(7, -1, -1)])

            bits2 = []
            for char in enc2:
                bits2.extend([(ord(char) >> i) & 1 for i in range(7, -1, -1)])

            # Сравниваем
            diff = sum(1 for i in range(64) if bits1[i] != bits2[i])
            print(f"Блок 1: {block1} -> {enc1.encode('latin-1').hex()}")
            print(f"Блок 2: {block2} -> {enc2.encode('latin-1').hex()}")
            print(f"Различающихся битов: {diff} из 64 ({diff / 64 * 100:.1f}%)")

if __name__ == "__main__":
    main()