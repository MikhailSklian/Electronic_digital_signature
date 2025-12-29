#ifndef BIGN_HPP
#define BIGN_HPP
#include <vector>
#include "bigmath.hpp"
#include "elliptic_curve.hpp" 

BigInt fromSTBHex(std::string hex);
std::string toSTBHex(const BigInt& val);

class CurveParams {
public:
    BigInt p, a, b, q;
    ECPoint G;
    void init();
};

class PrivateKey {
public:
    BigInt x;
    std::vector<uint8_t> to_bytes() const;
    static PrivateKey from_bytes(const uint8_t* in, size_t in_len);
};

class PublicKey {
public:
    ECPoint Y;
    std::vector<uint8_t> to_bytes() const;
    static PublicKey from_bytes(const uint8_t* in, size_t in_len);
};

class Signature {
public:
    BigInt r, s;
    std::vector<uint8_t> to_bytes() const;
    static Signature from_bytes(const uint8_t* in, size_t in_len);
};

class Bign {
public:
    static bool generate_keypair(const CurveParams& curve, PrivateKey& sk, PublicKey& pk);
    static bool sign(const CurveParams& curve, const PrivateKey& sk, const uint8_t* msg, size_t len, Signature& sig);
    static bool verify(const CurveParams& curve, const PublicKey& pk, const uint8_t* msg, size_t len, const Signature& sig);
};

#endif