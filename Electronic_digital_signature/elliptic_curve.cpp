#define _CRT_SECURE_NO_WARNINGS
#include "elliptic_curve.hpp"
#include "bigmath_internal.hpp"
#include <iostream>
#include <vector>
#include <iomanip>
#include <sstream>

using namespace std;

static BigInt force_mod(const BigInt& a, const BigInt& p) {
    return BigInt::modNaive(a, p);
}

static BigInt safe_sub_mod(const BigInt& a, const BigInt& b, const BigInt& p) {
    BigInt a_m = force_mod(a, p);
    BigInt b_m = force_mod(b, p);
    if (a_m.cmp(b_m) >= 0) return BigInt::sub(a_m, b_m);
    BigInt diff = BigInt::sub(b_m, a_m);
    return BigInt::sub(p, diff);
}

BigInt subMod(const BigInt& a, const BigInt& b, const BigInt& p) { return safe_sub_mod(a, b, p); }
BigInt safeSubMod(const BigInt& a, const BigInt& b, const BigInt& p) { return safe_sub_mod(a, b, p); }

EllipticCurve::EllipticCurve(const BigInt& p_, const BigInt& a_, const BigInt& b_)
    : p(p_), a(a_), b(b_) {}

ECPoint EllipticCurve::createPoint(const BigInt& x, const BigInt& y) const {
    return ECPoint(x, y, false);
}

bool EllipticCurve::isOnCurve(const ECPoint& point) const {
    if (point.infinite) return true;

    // y^2 mod p
    BigInt y2 = force_mod(BigInt::mulNaive(point.y, point.y), p);

    // x^3 + ax + b mod p
    BigInt x2 = force_mod(BigInt::mulNaive(point.x, point.x), p);
    BigInt x3 = force_mod(BigInt::mulNaive(x2, point.x), p);
    BigInt ax = force_mod(BigInt::mulNaive(a, point.x), p);

    BigInt rhs = force_mod(BigInt::add(force_mod(BigInt::add(x3, ax), p), b), p);

    return (y2.cmp(rhs) == 0);
}

bool EllipticCurve::isPointOnCurve(const BigInt& x, const BigInt& y) const {
    return isOnCurve(ECPoint(x, y, false));
}

ECPoint EllipticCurve::addPoints(const ECPoint& P1, const ECPoint& P2) const {
    if (P1.infinite) return P2;
    if (P2.infinite) return P1;

    if (P1.x.cmp(P2.x) == 0) {
        if (P1.y.cmp(P2.y) == 0) return doublePoint(P1);
        return ECPoint(BigInt::fromU64(0), BigInt::fromU64(0), true);
    }

    BigInt dy = safe_sub_mod(P2.y, P1.y, p);
    BigInt dx = safe_sub_mod(P2.x, P1.x, p);
    BigInt invDx = BigInt::modInv(dx, p);

    BigInt lambda = force_mod(BigInt::mulNaive(dy, invDx), p);

    BigInt x3 = force_mod(BigInt::mulNaive(lambda, lambda), p);
    x3 = safe_sub_mod(x3, P1.x, p);
    x3 = safe_sub_mod(x3, P2.x, p);

    BigInt y3 = force_mod(BigInt::mulNaive(lambda, safe_sub_mod(P1.x, x3, p)), p);
    y3 = safe_sub_mod(y3, P1.y, p);

    return ECPoint(x3, y3, false);
}

ECPoint EllipticCurve::doublePoint(const ECPoint& P) const {
    if (P.infinite || P.y.cmp(BigInt::fromU64(0)) == 0) {
        return ECPoint(BigInt::fromU64(0), BigInt::fromU64(0), true);
    }

    BigInt x2 = force_mod(BigInt::mulNaive(P.x, P.x), p);
    BigInt num = force_mod(BigInt::add(force_mod(BigInt::mulNaive(x2, BigInt::fromU64(3)), p), a), p);
    BigInt den = force_mod(BigInt::mulNaive(P.y, BigInt::fromU64(2)), p);
    BigInt invDen = BigInt::modInv(den, p);

    BigInt lambda = force_mod(BigInt::mulNaive(num, invDen), p);

    BigInt x3 = force_mod(BigInt::mulNaive(lambda, lambda), p);
    x3 = safe_sub_mod(x3, P.x, p);
    x3 = safe_sub_mod(x3, P.x, p);

    BigInt y3 = force_mod(BigInt::mulNaive(lambda, safe_sub_mod(P.x, x3, p)), p);
    y3 = safe_sub_mod(y3, P.y, p);

    return ECPoint(x3, y3, false);
}

ECPoint EllipticCurve::scalarMultiply(const BigInt& k, const ECPoint& P) const {
    ECPoint res(BigInt::fromU64(0), BigInt::fromU64(0), true);
    ECPoint temp = P;

    BigInt e = k;
    while (e.cmp(BigInt::fromU64(0)) > 0) {
        BigInt rem;
        BigInt q = BigInt::divmod(e, BigInt::fromU64(2), &rem);

        if (rem.cmp(BigInt::fromU64(1)) == 0) {
            res = addPoints(res, temp);
        }
        temp = doublePoint(temp);
        e = q;
    }
    return res;
}

bool EllipticCurve::isValid() const {
    return p.cmp(BigInt::fromU64(3)) > 0;
}

namespace ECFormat {
    BigInt bytesToBigInt(const std::vector<uint8_t>& data) {
        std::stringstream ss;
        for (auto b : data) ss << std::hex << std::setw(2) << std::setfill('0') << (int)b;
        return BigInt::fromHex(ss.str());
    }

    std::vector<uint8_t> bigIntToBytes(const BigInt& value, size_t byteLength) {
        std::vector<uint8_t> res(byteLength, 0);
        std::string hex = value.toHex();
        while (hex.length() < byteLength * 2) hex = "0" + hex;
        if (hex.length() > byteLength * 2) hex = hex.substr(hex.length() - byteLength * 2);
        for (size_t i = 0; i < byteLength; ++i) {
            res[i] = (uint8_t)std::stoul(hex.substr(i * 2, 2), nullptr, 16);
        }
        return res;
    }

    std::vector<uint8_t> pointToBytes(const ECPoint& point, const EllipticCurve& curve) {
        size_t len = (exported_count_bits(curve.getModulus()) + 7) / 8;
        std::vector<uint8_t> out;
        std::vector<uint8_t> xb = bigIntToBytes(point.x, len);
        std::vector<uint8_t> yb = bigIntToBytes(point.y, len);
        out.insert(out.end(), xb.begin(), xb.end());
        out.insert(out.end(), yb.begin(), yb.end());
        return out;
    }

    ECPoint bytesToPoint(const std::vector<uint8_t>& data, const EllipticCurve& curve) {
        size_t len = data.size() / 2;
        if (len == 0) return ECPoint(BigInt(0), BigInt(0), true);
        return ECPoint(bytesToBigInt(std::vector<uint8_t>(data.begin(), data.begin() + len)),
            bytesToBigInt(std::vector<uint8_t>(data.begin() + len, data.end())), false);
    }
}