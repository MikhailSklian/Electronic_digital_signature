#ifndef ELLIPTIC_CURVE_HPP
#define ELLIPTIC_CURVE_HPP
#include "bigmath.hpp"
#include <vector>

// 1. Сначала определяем точку
class ECPoint {
public:
    BigInt x, y;
    bool infinite;
    ECPoint(const BigInt& x_ = BigInt(0), const BigInt& y_ = BigInt(0), bool inf = false)
        : x(x_), y(y_), infinite(inf) {}
};

BigInt safeSubMod(const BigInt& a, const BigInt& b, const BigInt& p);

// 2. Затем определяем кривую
class EllipticCurve {
private:
    BigInt p, a, b;
public:
    EllipticCurve(const BigInt& p_, const BigInt& a_, const BigInt& b_);

    ECPoint createPoint(const BigInt& x, const BigInt& y) const;
    bool isPointOnCurve(const BigInt& x, const BigInt& y) const;
    bool isOnCurve(const ECPoint& p) const;
    bool isValid() const;

    ECPoint addPoints(const ECPoint& P, const ECPoint& Q) const;
    ECPoint doublePoint(const ECPoint& P) const;
    ECPoint scalarMultiply(const BigInt& k, const ECPoint& P) const;

    BigInt getModulus() const { return p; }
};

// 3. Форматирование (использует и ECPoint, и EllipticCurve)
namespace ECFormat {
    std::vector<uint8_t> pointToBytes(const ECPoint& point, const EllipticCurve& curve);
    ECPoint bytesToPoint(const std::vector<uint8_t>& data, const EllipticCurve& curve);
    std::vector<uint8_t> bigIntToBytes(const BigInt& value, size_t byteLength);
    BigInt bytesToBigInt(const std::vector<uint8_t>& data);
}

#endif