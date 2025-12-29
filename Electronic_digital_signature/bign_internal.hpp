#ifndef BIGN_INTERNAL_HPP
#define BIGN_INTERNAL_HPP
#include "bign.hpp"
#include "elliptic_curve.hpp"
#include "belt_hash.hpp"
#include <memory>
#include <vector>
#include <stdexcept>

//Вспомогательные функции для реализации алгоритмов Bign 
namespace BignInternal {
    // Уровни стойкости
    enum SecurityLevel {
        LEVEL_128 = 128,
        LEVEL_192 = 192,
        LEVEL_256 = 256
    };

    CurveParams generateCurveParams(SecurityLevel level);

    bool validateCurveParams(const CurveParams& params);
    bool generateKeyPair(const CurveParams& curve, PrivateKey& sk, PublicKey& pk);
    bool validatePublicKey(const CurveParams& curve, const PublicKey& pk);

    BigInt generateEphemeralKey(const CurveParams& curve,
        const PrivateKey& privateKey,
        const std::vector<uint8_t>& messageHash,
        const std::vector<uint8_t>& oid);

    std::vector<uint8_t> hashMessage(const std::vector<uint8_t>& message, size_t bitLength);

    Signature computeSignature(const CurveParams& curve,
        const PrivateKey& privateKey,
        const std::vector<uint8_t>& message);

    bool verifySignature(const CurveParams& curve,
        const PublicKey& publicKey,
        const std::vector<uint8_t>& message,
        const Signature& signature);

    std::vector<uint8_t> signatureToBytes(const Signature& sig, size_t l);
    Signature bytesToSignature(const std::vector<uint8_t>& data, size_t l);
    std::vector<uint8_t> getBeltHashOID();
}

#endif // BIGN_INTERNAL_HPP