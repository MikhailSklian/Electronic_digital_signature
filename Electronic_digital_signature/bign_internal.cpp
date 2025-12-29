#include "bign_internal.hpp"
#include "bigmath_internal.hpp"
#include "belt_hash.hpp"
#include <random>
#include <chrono>
#include <algorithm>
#include <iostream>

using namespace std;

namespace BignInternal {

    CurveParams BignInternal::generateCurveParams(SecurityLevel level) {
        CurveParams params;

        if (level == LEVEL_128) {
            // bign-curve256v1 (Таблица Б.1)
            params.p = fromSTBHex("43FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
            params.a = fromSTBHex("40FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
            params.b = fromSTBHex("F1039CD66B7D2EB253928B976950F54CBEFBD8E4AB3AC1D2EDA8F315156CCE77");
            params.q = fromSTBHex("07663D2699BF5A7EFC4DFB0DD68E5CD9FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");

            BigInt Gx = BigInt::fromU64(0);
            BigInt Gy = fromSTBHex("936A510418CF291E52F608C4663991785D83D651A3C9E45C9FD616FB3CFCF76B");
            params.G = ECPoint(Gx, Gy, false);
        }

        return params;
    }

    // Проверка параметров эллиптической кривой
    bool validateCurveParams(const CurveParams& params) {
        try {
            EllipticCurve curve(params.p, params.a, params.b);

            if (!curve.isValid()) {
                return false;
            }

            if (params.G.infinite) {
                return false;
            }

            if (!curve.isPointOnCurve(params.G.x, params.G.y)) {
                return false;
            }

            if (params.q.cmp(BigInt::fromU64(0)) <= 0) {
                return false;
            }

            ECPoint qG = curve.scalarMultiply(params.q, params.G);
            if (!qG.infinite) {
                return false;
            }

            return true;
        }
        catch (...) {
            return false;
        }
    }

    // Генерация пары ключей
    bool generateKeyPair(const CurveParams& curve, PrivateKey& sk, PublicKey& pk) {
        try {
            EllipticCurve ec(curve.p, curve.a, curve.b);

            // Генерация случайного личного ключа 1 <= x < q
            BigInt q_minus_1 = exported_internal_sub(curve.q, BigInt::fromU64(1));
            sk.x = exported_random_in_range(BigInt::fromU64(1), q_minus_1);

            // Вычисление открытого ключа Y = x * G
            pk.Y = ec.scalarMultiply(sk.x, curve.G);
            pk.Y.infinite = false;

            // Проверка, что точка на кривой
            if (!ec.isPointOnCurve(pk.Y.x, pk.Y.y)) {
                throw std::runtime_error("Generated public key not on curve");
            }

            return true;
        }
        catch (const std::exception& e) {
            std::cout << "Ошибка генерации ключей: " << e.what() << "\n";
            return false;
        }
    }

    // Проверка открытого ключа
    bool validatePublicKey(const CurveParams& curve, const PublicKey& pk) {
        try {
            EllipticCurve ec(curve.p, curve.a, curve.b);

            if (pk.Y.infinite) {
                return false;
            }

            // Используем публичный метод
            if (!ec.isPointOnCurve(pk.Y.x, pk.Y.y)) {
                return false;
            }

            ECPoint qQ = ec.scalarMultiply(curve.q, pk.Y);
            if (!qQ.infinite) {
                return false;
            }

            return true;
        }
        catch (...) {
            return false;
        }
    }

    BigInt generateEphemeralKey(const CurveParams& curve,
        const PrivateKey& privateKey,
        const vector<uint8_t>& messageHash) {

        // k = Hash(d || messageHash || OID) mod q

        vector<uint8_t> k_seed = privateKey.to_bytes(); // Секретный ключ x (d)
        k_seed.insert(k_seed.end(), messageHash.begin(), messageHash.end());

        vector<uint8_t> k_hash = BeltHash::hash(k_seed.data(), k_seed.size());

        // Превращаем хеш в BigInt и берем mod q
        BigInt k = BigInt::modNaive(ECFormat::bytesToBigInt(k_hash), curve.q);

        if (k == BigInt::fromU64(0)) return BigInt::fromU64(1);

        return k;
    }

    // Вычисление хеша сообщения
    vector<uint8_t> hashMessage(const vector<uint8_t>& message, size_t bitLength) {
        vector<uint8_t> hash = BeltHash::hash(message);

        size_t byteLength = bitLength / 8;
        if (byteLength < hash.size()) {
            hash.resize(byteLength);
        }

        return hash;
    }

    // Получение OID для belt-hash
    vector<uint8_t> getBeltHashOID() {
        return BeltHash::getOID();
    }

    Signature BignInternal::computeSignature(const CurveParams& params, const PrivateKey& privKey, const std::vector<uint8_t>& message) {
        // 1. Считаем хеш сообщения (просто хеш, без R)
        vector<uint8_t> messageHash = BeltHash::hash(message);

        // 2. Генерируем k детерминировано (как требует стандарт)
        BigInt k = generateEphemeralKey(params, privKey, messageHash);

        // 3. R = k * G
        EllipticCurve curve(params.p, params.a, params.b);
        ECPoint R = curve.scalarMultiply(k, params.G);

        // 4. Вычисляем основной хеш для подписи: H(M || R)
        std::vector<uint8_t> hashBuffer = message;
        std::vector<uint8_t> rx = ECFormat::bigIntToBytes(R.x, 32);
        std::vector<uint8_t> ry = ECFormat::bigIntToBytes(R.y, 32);
        hashBuffer.insert(hashBuffer.end(), rx.begin(), rx.end());
        hashBuffer.insert(hashBuffer.end(), ry.begin(), ry.end());

        std::vector<uint8_t> h = BeltHash::hash(hashBuffer.data(), hashBuffer.size());

        // 5. r = младшие 128 бит хеша
        std::vector<uint8_t> r_part(h.begin(), h.begin() + 16);
        BigInt r = ECFormat::bytesToBigInt(r_part);

        // 6. s = (rd + k) mod q
        BigInt rd = BigInt::modNaive(BigInt::mulNaive(r, privKey.x), params.q);
        BigInt s = BigInt::modNaive(BigInt::add(k, rd), params.q);

        return { r, s };
    }

    bool BignInternal::verifySignature(const CurveParams& params, const PublicKey& pubKey, const std::vector<uint8_t>& message, const Signature& sig) {
        EllipticCurve curve(params.p, params.a, params.b);
        if (sig.s.cmp(params.q) >= 0 || sig.s.cmp(BigInt::fromU64(0)) == 0) return false;

        // R' = sG - rQ = sG + r(-Q)
        ECPoint sG = curve.scalarMultiply(sig.s, params.G);
        BigInt negY = safeSubMod(params.p, pubKey.Y.y, params.p);
        ECPoint invQ(pubKey.Y.x, negY, false);
        ECPoint rQ = curve.scalarMultiply(sig.r, invQ);
        ECPoint R_prime = curve.addPoints(sG, rQ);

        if (R_prime.infinite) return false;

        // Сборка хеша: M || R.x || R.y
        std::vector<uint8_t> buffer = message;
        std::vector<uint8_t> rx = ECFormat::bigIntToBytes(R_prime.x, 32);
        std::vector<uint8_t> ry = ECFormat::bigIntToBytes(R_prime.y, 32);
        buffer.insert(buffer.end(), rx.begin(), rx.end());
        buffer.insert(buffer.end(), ry.begin(), ry.end());

        std::vector<uint8_t> h = BeltHash::hash(buffer.data(), buffer.size());
        std::vector<uint8_t> r_calc_vec(h.begin(), h.begin() + 16);
        BigInt r_calc = ECFormat::bytesToBigInt(r_calc_vec);

        return sig.r.cmp(r_calc) == 0;
    }

    // Преобразование подписи в вектор байт
    vector<uint8_t> signatureToBytes(const Signature& sig, size_t l) {
        // l - уровень стойкости в байтах
        size_t r_bytes_len = l;        // r занимает l байт
        size_t s_bytes_len = 2 * l;    // s занимает 2l байт

        vector<uint8_t> result;

        // Конвертируем r
        vector<uint8_t> r_bytes = ECFormat::bigIntToBytes(sig.r, r_bytes_len);
        result.insert(result.end(), r_bytes.begin(), r_bytes.end());

        // Конвертируем s
        vector<uint8_t> s_bytes = ECFormat::bigIntToBytes(sig.s, s_bytes_len);
        result.insert(result.end(), s_bytes.begin(), s_bytes.end());

        return result;
    }

    // Преобразование вектора байт в подпись
    Signature bytesToSignature(const vector<uint8_t>& data, size_t l) {
        if (data.size() != 3 * l) {
            throw invalid_argument("Invalid signature data length");
        }

        Signature sig;

        // Извлекаем r (первые l байт)
        vector<uint8_t> r_bytes(data.begin(), data.begin() + l);
        sig.r = ECFormat::bytesToBigInt(r_bytes);

        // Извлекаем s (следующие 2l байт)
        vector<uint8_t> s_bytes(data.begin() + l, data.end());
        sig.s = ECFormat::bytesToBigInt(s_bytes);

        return sig;
    }
}