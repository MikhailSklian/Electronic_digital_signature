#include "bign.hpp"
#include "bign_internal.hpp"
#include "elliptic_curve.hpp"
#include "bigmath_internal.hpp"
#include <stdexcept>
#include <cstring>
#include <algorithm>
#include <iostream>
#include <vector>

using namespace std;

BigInt fromSTBHex(std::string hex) {
    // 1. Убираем пробелы, если они есть
    hex.erase(std::remove(hex.begin(), hex.end(), ' '), hex.end());

    // 2. СТБ пишет младшие байты СЛЕВА. 
    std::string bigEndianHex = "";
    for (int i = (int)hex.length() - 2; i >= 0; i -= 2) {
        bigEndianHex += hex.substr(i, 2);
    }
    return BigInt::fromHex(bigEndianHex);
}

std::string toSTBHex(const BigInt& val) {
    std::string be = val.toHex();
    // Добиваем нулями до 64 символов (для 256 бит)
    while (be.length() < 64) be = "0" + be;

    std::string le = "";
    for (int i = (int)be.length() - 2; i >= 0; i -= 2) {
        le += be.substr(i, 2);
    }
    return le;
}

void CurveParams::init() {
    // Вызываем генератор для стандартного уровня 128 бит
    // *this = ... позволяет скопировать все поля (p, a, b, q, G) сразу
    *this = BignInternal::generateCurveParams(BignInternal::LEVEL_128);
}

// ============================================================================
// РЕАЛИЗАЦИЯ МЕТОДОВ ДАННЫХ (Ключи и Подпись)
// ============================================================================

vector<uint8_t> PrivateKey::to_bytes() const {
    return ECFormat::bigIntToBytes(x, 32);
}

PrivateKey PrivateKey::from_bytes(const uint8_t* in, size_t in_len) {
    vector<uint8_t> data(in, in + in_len);
    PrivateKey sk;
    sk.x = ECFormat::bytesToBigInt(data);
    return sk;
}

vector<uint8_t> PublicKey::to_bytes() const {
    // Для 256-битной кривой координаты X и Y занимают по 32 байта
    EllipticCurve tempCurve(BigInt::fromU64(0), BigInt::fromU64(0), BigInt::fromU64(0));
    // На самом деле pointToBytes требует кривую только для определения длины модуля
    // Но так как мы знаем, что это 256 бит, используем фиксированную длину 32
    return ECFormat::pointToBytes(Y, EllipticCurve(BigInt::fromHex("43FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"), BigInt(0), BigInt(0)));
}

PublicKey PublicKey::from_bytes(const uint8_t* in, size_t in_len) {
    vector<uint8_t> data(in, in + in_len);
    PublicKey pk;
    pk.Y = ECFormat::bytesToPoint(data, EllipticCurve(BigInt::fromHex("43FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"), BigInt(0), BigInt(0)));
    return pk;
}

vector<uint8_t> Signature::to_bytes() const {
    // r (32 байта) + s (64 байта для уровня 128)
    vector<uint8_t> r_b = ECFormat::bigIntToBytes(r, 32);
    vector<uint8_t> s_b = ECFormat::bigIntToBytes(s, 64);
    r_b.insert(r_b.end(), s_b.begin(), s_b.end());
    return r_b;
}

Signature Signature::from_bytes(const uint8_t* in, size_t in_len) {
    Signature sig;
    if (in_len < 32) return sig;
    vector<uint8_t> r_b(in, in + 32);
    vector<uint8_t> s_b(in + 32, in + in_len);
    sig.r = ECFormat::bytesToBigInt(r_b);
    sig.s = ECFormat::bytesToBigInt(s_b);
    return sig;
}

// ============================================================================
// ОСНОВНОЙ КЛАСС Bign
// ============================================================================

bool Bign::generate_keypair(const CurveParams& curve, PrivateKey& sk, PublicKey& pk) {
    try {
        EllipticCurve ec(curve.p, curve.a, curve.b);

        // 1. Проверка параметров
        if (!ec.isOnCurve(curve.G)) {
            return false;
        }

        // 2. Генерация секретного ключа x в диапазоне [1, q-1]
        sk.x = exported_random_in_range(BigInt::fromU64(1), curve.q);

        // 3. Вычисление открытого ключа Y = xG
        pk.Y = ec.scalarMultiply(sk.x, curve.G);

        return true;
    }
    catch (...) {
        return false;
    }
}

bool Bign::sign(const CurveParams& curve, const PrivateKey& sk, const uint8_t* msg, size_t len, Signature& sig) {
    try {
        vector<uint8_t> message(msg, msg + len);
        sig = BignInternal::computeSignature(curve, sk, message);
        return true;
    }
    catch (...) {
        return false;
    }
}

bool Bign::verify(const CurveParams& curve, const PublicKey& pk, const uint8_t* msg, size_t len, const Signature& sig) {
    try {
        vector<uint8_t> message(msg, msg + len);
        return BignInternal::verifySignature(curve, pk, message, sig);
    }
    catch (...) {
        return false;
    }
}