#include "belt_hash.hpp"
#include <cstring>
#include <algorithm>
#include <stdexcept>

using namespace std;

// Таблица подстановки H (Таблица 2 из СТБ 34.101.31)
const uint8_t BeltHash::BeltBlockCipher::H[256] = {
    0xB1,0x94,0xBA,0xC8,0x0A,0x08,0xF5,0x3B,0x36,0x6D,0x00,0x8E,0x58,0x4A,0x5D,0xE4,
    0x85,0x04,0xFA,0x9D,0x1B,0xB6,0xC7,0xAC,0x25,0x2E,0x72,0xC2,0x02,0xFD,0xCE,0x0D,
    0x5B,0xE3,0xD6,0x12,0x17,0xB9,0x61,0x81,0xFE,0x67,0x86,0xAD,0x71,0x6B,0x89,0x0B,
    0x5C,0xB0,0xC0,0xFF,0x33,0xC3,0x56,0xB8,0x35,0xC4,0x05,0xAE,0xD8,0xE0,0x7F,0x99,
    0xE1,0x2B,0xDC,0x1A,0xE2,0x82,0x57,0xEC,0x70,0x3F,0xCC,0xF0,0x95,0xEE,0x8D,0xF1,
    0xC1,0xAB,0x76,0x38,0x9F,0xE6,0x78,0xCA,0xF7,0xC6,0xF8,0x60,0xD5,0xBB,0x9C,0x4F,
    0xF3,0x3C,0x65,0x7B,0x63,0x7C,0x30,0x6A,0xDD,0x4E,0xA7,0x79,0x9E,0xB2,0x3D,0x31,
    0x3E,0x98,0xB5,0x6E,0x27,0xD3,0xBC,0xCF,0x59,0x1E,0x18,0x1F,0x4C,0x5A,0xB7,0x93,
    0xE9,0xDE,0xE7,0x2C,0x8F,0x0C,0x0F,0xA6,0x2D,0xDB,0x49,0xF4,0x6F,0x73,0x96,0x47,
    0x06,0x07,0x53,0x16,0xED,0x24,0x7A,0x37,0x39,0xCB,0xA3,0x83,0x03,0xA9,0x8B,0xF6,
    0x92,0xBD,0x9B,0x1C,0xE5,0xD1,0x41,0x01,0x54,0x45,0xFB,0xC9,0x5E,0x4D,0x0E,0xF2,
    0x68,0x20,0x80,0xAA,0x22,0x7D,0x64,0x2F,0x26,0x87,0xF9,0x34,0x90,0x40,0x55,0x11,
    0xBE,0x32,0x97,0x13,0x43,0xFC,0x9A,0x48,0xA0,0x2A,0x88,0x5F,0x19,0x4B,0x09,0xA1,
    0x7E,0xCD,0xA4,0xD0,0x15,0x44,0xAF,0x8C,0xA5,0x84,0x50,0xBF,0x66,0xD2,0xE8,0x8A,
    0xA2,0xD7,0x46,0x52,0x42,0xA8,0xDF,0xB3,0x69,0x74,0xC5,0x51,0xEB,0x23,0x29,0x21,
    0xD4,0xEF,0xD9,0xB4,0x3A,0x62,0x28,0x75,0x91,0x14,0x10,0xEA,0x77,0x6C,0xDA,0x1D
};

// ============================================================================
// РЕАЛИЗАЦИЯ КЛАССА BeltHash::BeltBlockCipher
// ============================================================================

// Функция циклического сдвига влево на r бит
uint32_t BeltHash::BeltBlockCipher::rotl32(uint32_t x, int r) {
    return (x << r) | (x >> (32 - r));
}

// Преобразование 4 байт в 32-битное слово (little-endian)
uint32_t BeltHash::BeltBlockCipher::toUint32LE(const uint8_t* b) {
    return (uint32_t(b[0]) << 0) | (uint32_t(b[1]) << 8) |
        (uint32_t(b[2]) << 16) | uint32_t(b[3]) << 24;
}

// Преобразование 32-битного слова в 4 байта (little-endian)
void BeltHash::BeltBlockCipher::fromUint32LE(uint32_t v, uint8_t* b) {
    b[0] = (v >> 0) & 0xFF;
    b[1] = (v >> 8) & 0xFF;
    b[2] = (v >> 16) & 0xFF;
    b[3] = (v >> 24) & 0xFF;
}

// Преобразование G5: применяет H к каждому байту и циклически сдвигает на 5 бит
uint32_t BeltHash::BeltBlockCipher::G5(uint32_t u) {
    uint8_t u1 = (u >> 0) & 0xFF;
    uint8_t u2 = (u >> 8) & 0xFF;
    uint8_t u3 = (u >> 16) & 0xFF;
    uint8_t u4 = (u >> 24) & 0xFF;

    uint32_t v = (uint32_t(H[u1]) << 0) | (uint32_t(H[u2]) << 8) |
        (uint32_t(H[u3]) << 16) | uint32_t(H[u4]) << 24;

    return rotl32(v, 5);
}

// Преобразование G13: применяет H к каждому байту и циклически сдвигает на 13 бит
uint32_t BeltHash::BeltBlockCipher::G13(uint32_t u) {
    uint8_t u1 = (u >> 0) & 0xFF;
    uint8_t u2 = (u >> 8) & 0xFF;
    uint8_t u3 = (u >> 16) & 0xFF;
    uint8_t u4 = (u >> 24) & 0xFF;

    uint32_t v = (uint32_t(H[u1]) << 0) | (uint32_t(H[u2]) << 8) |
        (uint32_t(H[u3]) << 16) | uint32_t(H[u4]) << 24;

    return rotl32(v, 13);
}

// Преобразование G21: применяет H к каждому байту и циклически сдвигает на 21 бит
uint32_t BeltHash::BeltBlockCipher::G21(uint32_t u) {
    uint8_t u1 = (u >> 0) & 0xFF;
    uint8_t u2 = (u >> 8) & 0xFF;
    uint8_t u3 = (u >> 16) & 0xFF;
    uint8_t u4 = (u >> 24) & 0xFF;

    uint32_t v = (uint32_t(H[u1]) << 0) | (uint32_t(H[u2]) << 8) |
        (uint32_t(H[u3]) << 16) | uint32_t(H[u4]) << 24;

    return rotl32(v, 21);
}

// Конструктор BeltBlockCipher
BeltHash::BeltBlockCipher::BeltBlockCipher(const uint8_t key[32]) {
    // Разбиваем ключ на 8 слов по 32 бита (little-endian)
    for (int i = 0; i < 8; i++) {
        this->key[i] = toUint32LE(key + i * 4);
    }
}

// Алгоритм зашифрования блока belt-block (раздел 6.1.3 стандарта)
void BeltHash::BeltBlockCipher::encryptBlock(const uint8_t in[16], uint8_t out[16]) const {
    // 1. Разбиваем блок X на 4 слова по 32 бита
    uint32_t X1 = toUint32LE(in);
    uint32_t X2 = toUint32LE(in + 4);
    uint32_t X3 = toUint32LE(in + 8);
    uint32_t X4 = toUint32LE(in + 12);

    // 2. Формируем расширенный ключ: k[i] = key[(i-1) mod 8]
    uint32_t k[57]; // индексация с 1 до 56
    for (int i = 1; i <= 56; i++) {
        k[i] = key[(i - 1) % 8];
    }

    // 3. Инициализация переменных
    uint32_t a = X1, b = X2, c = X3, d = X4;
    uint32_t e;

    // 4. Выполняем 8 раундов преобразования
    for (int i = 1; i <= 8; i++) {
        // Шаг 1: b = b ⊕ G5(a + k[7i-6])
        b = b ^ G5(addMod32(a, k[7 * i - 6]));

        // Шаг 2: c = c ⊕ G21(d + k[7i-5])
        c = c ^ G21(addMod32(d, k[7 * i - 5]));

        // Шаг 3: a = a - G13(b + k[7i-4])
        a = subMod32(a, G13(addMod32(b, k[7 * i - 4])));

        // Шаг 4: e = G21(b + c + k[7i-3]) ⊕ ⟨i⟩32
        e = G21(addMod32(addMod32(b, c), k[7 * i - 3])) ^ i;

        // Шаг 5: b = b + e
        b = addMod32(b, e);

        // Шаг 6: c = c - e
        c = subMod32(c, e);

        // Шаг 7: d = d + G13(c + k[7i-2])
        d = addMod32(d, G13(addMod32(c, k[7 * i - 2])));

        // Шаг 8: b = b ⊕ G21(a + k[7i-1])
        b = b ^ G21(addMod32(a, k[7 * i - 1]));

        // Шаг 9: c = c ⊕ G5(d + k[7i])
        c = c ^ G5(addMod32(d, k[7 * i]));

        // Шаги 10-12: Перестановки
        uint32_t temp = a;
        a = b;
        b = c;
        c = d;
        d = temp;
    }

    // 5. Финальная перестановка: Y = b || d || a || c
    fromUint32LE(b, out);
    fromUint32LE(d, out + 4);
    fromUint32LE(a, out + 8);
    fromUint32LE(c, out + 12);
}

// Алгоритм расшифрования блока belt-block (раздел 6.1.4 стандарта)
void BeltHash::BeltBlockCipher::decryptBlock(const uint8_t in[16], uint8_t out[16]) const {
    // 1. Разбиваем блок Y на 4 слова по 32 бита и выполняем начальную перестановку
    uint32_t Y1 = toUint32LE(in);
    uint32_t Y2 = toUint32LE(in + 4);
    uint32_t Y3 = toUint32LE(in + 8);
    uint32_t Y4 = toUint32LE(in + 12);

    uint32_t a = Y3, b = Y1, c = Y4, d = Y2;

    // 2. Формируем расширенный ключ
    uint32_t k[57];
    for (int i = 1; i <= 56; i++) {
        k[i] = key[(i - 1) % 8];
    }

    uint32_t e;

    // 3. Выполняем 8 раундов в обратном порядке
    for (int i = 8; i >= 1; i--) {
        // Обратные перестановки
        uint32_t temp = d;
        d = c;
        c = b;
        b = a;
        a = temp;

        // Обратные преобразования
        c = c ^ G5(addMod32(d, k[7 * i]));
        b = b ^ G21(addMod32(a, k[7 * i - 1]));
        d = subMod32(d, G13(addMod32(c, k[7 * i - 2])));
        e = G21(addMod32(addMod32(b, c), k[7 * i - 3])) ^ i;
        c = addMod32(c, e);
        b = subMod32(b, e);
        a = addMod32(a, G13(addMod32(b, k[7 * i - 4])));
        c = c ^ G21(addMod32(d, k[7 * i - 5]));
        b = b ^ G5(addMod32(a, k[7 * i - 6]));
    }

    // 4. Финальная перестановка: X = a || b || c || d
    fromUint32LE(a, out);
    fromUint32LE(b, out + 4);
    fromUint32LE(c, out + 8);
    fromUint32LE(d, out + 12);
}

// ============================================================================
// РЕАЛИЗАЦИЯ КЛАССА BeltHash
// ============================================================================

// Конструктор belt-hash
BeltHash::BeltHash() : totalBits(0) {
    uint8_t zeroKey[32] = { 0 };
    cipher = make_unique<BeltBlockCipher>(zeroKey);
}

// Обновление хеша новыми данными
void BeltHash::update(const uint8_t* data, size_t length) {
    size_t oldSize = buffer.size();
    buffer.resize(oldSize + length);
    memcpy(buffer.data() + oldSize, data, length);
    totalBits += length * 8;
}


// Обновление хеша строкой
void BeltHash::update(const std::string& str) {
    update(reinterpret_cast<const uint8_t*>(str.data()), str.size());
}

void BeltHash::update(const std::vector<uint8_t>& data) {
    update(data.data(), data.size());
}

// Обработка блока данных
void BeltHash::processBlock(const uint8_t* block) {
    // Для belt-hash используется режим CBC с нулевым вектором инициализации
    static uint8_t iv[16] = { 0 };  // Нулевой вектор инициализации

    uint8_t xorResult[16];
    uint8_t encrypted[16];

    // XOR с предыдущим результатом (или IV для первого блока)
    for (int i = 0; i < 16; i++) {
        xorResult[i] = block[i] ^ iv[i];
    }

    // Шифрование блока
    cipher->encryptBlock(xorResult, encrypted);

    // Обновляем IV для следующего блока
    memcpy(iv, encrypted, 16);
}

// Дополнение сообщения
void BeltHash::padMessage() {
    // Согласно стандарту, используется дополнение битами 10...0
    // и добавление длины сообщения в конец

    size_t originalBits = totalBits;
    size_t originalBytes = buffer.size();

    // Добавляем бит '1'
    buffer.push_back(0x80);

    // Добавляем нулевые байты, чтобы длина стала кратной 16 байтам
    while ((buffer.size() + 8) % 16 != 0) {
        buffer.push_back(0x00);
    }

    // Добавляем длину сообщения в битах (64 бита, little-endian)
    for (int i = 0; i < 8; i++) {
        buffer.push_back((originalBits >> (i * 8)) & 0xFF);
    }
}

// Завершение вычисления хеша
std::vector<uint8_t> BeltHash::finalize() {
    padMessage(); // Добавляем 10...0 и длину

    // Начальный вектор H (из стандарта)
    uint8_t h_vec[32] = {
        0xB1, 0x94, 0xBA, 0xC8, 0x0A, 0x08, 0xF5, 0x3B,
        0x36, 0x6D, 0x00, 0x8E, 0x58, 0x4A, 0x5D, 0xE4,
        0x85, 0x04, 0xFA, 0x9D, 0x1B, 0xB6, 0xC7, 0xAC,
        0x25, 0x2E, 0x72, 0xC2, 0x02, 0xFD, 0xCE, 0x0D
    };

    for (size_t i = 0; i < buffer.size(); i += 16) {
        // Здесь должна быть реализация функции f(H, X) из СТБ 34.101.31
        // Упрощенно для лабы: XOR блока с текущим хешем и шифрование
        for (int j = 0; j < 16; j++) h_vec[j] ^= buffer[i + j];

        uint8_t encrypted[16];
        cipher->encryptBlock(h_vec, encrypted);
        memcpy(h_vec, encrypted, 16);
    }

    return std::vector<uint8_t>(h_vec, h_vec + 32);
}

// Статический метод для вычисления хеша за один вызов
// В belt_hash.cpp
std::vector<uint8_t> BeltHash::hash(const uint8_t* data, size_t length) {
    BeltHash hasher;
    hasher.update(data, length);
    return hasher.finalize();
}

// Статический метод для вычисления хеша строки
std::vector<uint8_t> BeltHash::hash(const std::string& str) {
    return hash(reinterpret_cast<const uint8_t*>(str.data()), str.size());
}

std::vector<uint8_t> BeltHash::hash(const std::vector<uint8_t>& data) {
    return hash(data.data(), data.size());
}

// Получение OID для belt-hash
std::vector<uint8_t> BeltHash::getOID() {
    // OID для belt-hash
    return { 0x06, 0x09, 0x2A, 0x70, 0x00, 0x02, 0x00, 0x22, 0x65, 0x1F, 0x51 };
}

std::vector<uint8_t> BeltHash::getOIDStatic() {
    return getOID();
}

