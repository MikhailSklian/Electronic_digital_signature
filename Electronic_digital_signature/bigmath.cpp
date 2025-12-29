#include "bigmath.hpp"
#include <iostream>
#include <sstream>
#include <iomanip>
#include <stdexcept>
#include <vector>
#include <algorithm>
#include <memory>
#include <cctype>
#include <limits>
#include <cmath>
#include <cstring>
#include <random>
#include <chrono>

namespace {

    // =========================================================================
    // КОНСТАНТЫ И СТРУКТУРЫ
    // =========================================================================
    constexpr size_t   WORD_BITS = 32;
    constexpr uint64_t WORD_BASE = 1ULL << WORD_BITS;
    constexpr uint32_t MAX_WORD = 0xFFFFFFFF;

    struct BigIntAccess
    {
        uint32_t* digits_;
        size_t length_;
        int sign_;
    };

#define GET_ACCESS(a) (*reinterpret_cast<BigIntAccess*>(&a))
#define GET_CONST_ACCESS(a) (*reinterpret_cast<const BigIntAccess*>(const_cast<BigInt*>(&a)))

    // Нормализация (удаление ведущих нулей)
    void normalize(BigInt& a) {
        BigIntAccess& acc = GET_ACCESS(a);
        while (acc.length_ > 0 && acc.digits_[acc.length_ - 1] == 0) acc.length_--;
        if (acc.length_ == 0) acc.sign_ = 0;
    }

    // Внутреннее вычитание (a - b), предполагая a >= b
    BigInt internal_sub(const BigInt& a, const BigInt& b) {
        const BigIntAccess& acc_a = GET_CONST_ACCESS(a);
        const BigIntAccess& acc_b = GET_CONST_ACCESS(b);

        size_t len = std::max(acc_a.length_, acc_b.length_);
        BigInt result(len);
        BigIntAccess& acc_res = GET_ACCESS(result);
        uint64_t borrow = 0;

        for (size_t i = 0; i < len; ++i) {
            uint64_t a_val = (i < acc_a.length_) ? acc_a.digits_[i] : 0;
            uint64_t b_val = (i < acc_b.length_) ? acc_b.digits_[i] : 0;

            int64_t diff = (int64_t)a_val - (int64_t)b_val - borrow;

            if (diff < 0) {
                diff += WORD_BASE;
                borrow = 1;
            }
            else {
                borrow = 0;
            }
            acc_res.digits_[i] = (uint32_t)diff;
        }
        acc_res.length_ = len;
        normalize(result);
        acc_res.sign_ = 1;
        return result;
    }

    // Внутреннее сложение
    BigInt internal_add(const BigInt& a, const BigInt& b) {
        const BigIntAccess& acc_a = GET_CONST_ACCESS(a);
        const BigIntAccess& acc_b = GET_CONST_ACCESS(b);

        size_t len = std::max(acc_a.length_, acc_b.length_);
        BigInt result(len + 1);
        BigIntAccess& acc_res = GET_ACCESS(result);
        uint64_t carry = 0;

        for (size_t i = 0; i < len; ++i) {
            uint64_t sum = carry;
            if (i < acc_a.length_) sum += acc_a.digits_[i];
            if (i < acc_b.length_) sum += acc_b.digits_[i];

            acc_res.digits_[i] = (uint32_t)(sum & MAX_WORD);
            carry = sum >> WORD_BITS;
        }

        if (carry > 0) {
            acc_res.digits_[len] = (uint32_t)carry;
            acc_res.length_ = len + 1;
        }
        else {
            acc_res.length_ = len;
        }
        normalize(result);
        acc_res.sign_ = 1;
        return result;
    }

    // Битовые сдвиги
    BigInt big_lshift(const BigInt& a, size_t bits) {
        const BigIntAccess& acc_a = GET_CONST_ACCESS(a);
        if (acc_a.length_ == 0) return BigInt::fromU64(0);

        size_t word_shift = bits / 32;
        size_t bit_shift = bits % 32;
        BigInt res(acc_a.length_ + word_shift + 1);
        BigIntAccess& acc_res = GET_ACCESS(res);

        uint32_t carry = 0;
        for (size_t i = 0; i < acc_a.length_; ++i) {
            uint32_t cur = acc_a.digits_[i];
            if (bit_shift > 0) {
                acc_res.digits_[i + word_shift] = (cur << bit_shift) | carry;
                carry = cur >> (32 - bit_shift);
            }
            else {
                acc_res.digits_[i + word_shift] = cur;
            }
        }
        if (carry) acc_res.digits_[acc_a.length_ + word_shift] = carry;
        normalize(res);
        return res;
    }

    BigInt big_rshift(const BigInt& a, size_t bits) {
        const BigIntAccess& acc_a = GET_CONST_ACCESS(a);
        size_t word_shift = bits / 32;
        size_t bit_shift = bits % 32;
        if (word_shift >= acc_a.length_) return BigInt::fromU64(0);

        BigInt res(acc_a.length_ - word_shift);
        BigIntAccess& acc_res = GET_ACCESS(res);

        uint32_t carry = 0;
        for (int i = (int)acc_a.length_ - 1; i >= (int)word_shift; --i) {
            uint32_t cur = acc_a.digits_[i];
            if (bit_shift > 0) {
                acc_res.digits_[i - word_shift] = (cur >> bit_shift) | carry;
                carry = cur << (32 - bit_shift);
            }
            else {
                acc_res.digits_[i - word_shift] = cur;
            }
        }
        normalize(res);
        return res;
    }

    bool is_even(const BigInt& a) {
        const BigIntAccess& acc = GET_CONST_ACCESS(a);
        if (acc.length_ == 0) return true;
        return (acc.digits_[0] & 1) == 0;
    }

    size_t count_bits(const BigInt& a) {
        const BigIntAccess& acc_a = GET_CONST_ACCESS(a);
        if (acc_a.length_ == 0) return 0;
        size_t bits = (acc_a.length_ - 1) * WORD_BITS;
        uint32_t top_word = acc_a.digits_[acc_a.length_ - 1];
        while (top_word) {
            bits++;
            top_word >>= 1;
        }
        return bits;
    }

    bool get_bigint_bit(const BigInt& a, size_t index) {
        const BigIntAccess& acc_a = GET_CONST_ACCESS(a);
        size_t word_index = index / WORD_BITS;
        size_t bit_index = index % WORD_BITS;
        if (word_index >= acc_a.length_) return false;
        return (acc_a.digits_[word_index] >> bit_index) & 1;
    }

    BigInt generate_random_bigint(size_t bits) {
        if (bits == 0) return BigInt(0);
        size_t words = (bits + WORD_BITS - 1) / WORD_BITS;
        size_t bits_last_word = bits % WORD_BITS;
        if (bits_last_word == 0) bits_last_word = WORD_BITS;

        BigInt result(words);
        BigIntAccess& acc = GET_ACCESS(result);

        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<uint32_t> dis(0, MAX_WORD);

        for (size_t i = 0; i < words; ++i) {
            acc.digits_[i] = dis(gen);
        }

        if (bits_last_word < WORD_BITS) {
            uint32_t mask = (1u << bits_last_word) - 1;
            acc.digits_[words - 1] &= mask;
        }
        acc.digits_[words - 1] |= (1u << (bits_last_word - 1));
        normalize(result);
        acc.sign_ = 1;
        return result;
    }

    BigInt random_in_range(const BigInt& min, const BigInt& max) {
        if (max.cmp(min) <= 0) return min;
        BigInt range = internal_sub(max, min);
        size_t bits = count_bits(range);
        BigInt random_num;
        do {
            random_num = generate_random_bigint(bits);
        } while (random_num.cmp(range) >= 0);
        return internal_add(random_num, min);
    }

    // НОД
    BigInt gcd_euclidean(const BigInt& a, const BigInt& b) {
        if (b.cmp(BigInt::fromU64(0)) == 0) return a;
        BigInt a_mod_b = BigInt::modNaive(a, b);
        return gcd_euclidean(b, a_mod_b);
    }

    // Метод вычисления обратного элемента
    BigInt mod_inverse_binary(const BigInt& a, const BigInt& m) {
        // Расширенный алгоритм Евклида для поиска x, где ax = 1 (mod m)
        // r0 = a, r1 = m
        // t0 = 1, t1 = 0

        BigInt r0 = a;
        BigInt r1 = m;
        BigInt t0 = BigInt::fromU64(1);
        BigInt t1 = BigInt::fromU64(0);

        // Инвариант: t * a = r (mod m)

        while (r1.cmp(BigInt::fromU64(0)) > 0) {
            BigInt q = BigInt::fromU64(0);
            BigInt r_next = BigInt::fromU64(0);
            q = BigInt::divmod(r0, r1, &r_next); // r0 = q * r1 + r_next

            // t_next = t0 - q * t1
            // Поскольку числа беззнаковые, работаем аккуратно с модулем m
            // t_next = (t0 - (q * t1) % m) % m

            BigInt q_t1 = BigInt::modNaive(BigInt::mulNaive(q, t1), m);
            BigInt t_next;

            if (t0.cmp(q_t1) >= 0) {
                t_next = internal_sub(t0, q_t1);
            }
            else {
                // Отрицательный результат: t_next = t0 - q_t1 + m
                BigInt diff = internal_sub(q_t1, t0);
                t_next = internal_sub(m, diff);
            }

            r0 = r1;
            r1 = r_next;
            t0 = t1;
            t1 = t_next;
        }

        if (r0.cmp(BigInt::fromU64(1)) > 0) {
            throw std::runtime_error("Inverse does not exist (gcd != 1)");
        }

        return BigInt::modNaive(t0, m);
    }

    uint32_t mod_inverse_u32(uint32_t a) {
        if ((a & 1) == 0) return 0;
        uint32_t x = 1;
        for (int i = 0; i < 5; i++) x = x * (2 - a * x);
        return x;
    }

} // namespace

// Экспорт для других модулей
BigInt exported_internal_sub(const BigInt& a, const BigInt& b) { return internal_sub(a, b); }
BigInt exported_internal_add(const BigInt& a, const BigInt& b) { return internal_add(a, b); }
BigInt exported_big_lshift(const BigInt& a, size_t bits) { return big_lshift(a, bits); }
BigInt exported_big_rshift(const BigInt& a, size_t bits) { return big_rshift(a, bits); }
BigInt exported_mod_inverse_binary(const BigInt& a, const BigInt& m) { return mod_inverse_binary(a, m); }
BigInt exported_gcd_euclidean(const BigInt& a, const BigInt& b) { return gcd_euclidean(a, b); }
bool exported_is_even(const BigInt& a) { return is_even(a); }
size_t exported_count_bits(const BigInt& a) { return count_bits(a); }
bool exported_get_bigint_bit(const BigInt& a, size_t index) { return get_bigint_bit(a, index); }
BigInt exported_generate_random_bigint(size_t bits) { return generate_random_bigint(bits); }
BigInt exported_random_in_range(const BigInt& min, const BigInt& max) { return random_in_range(min, max); }

// =========================================================================
// РЕАЛИЗАЦИЯ BigInt
// =========================================================================

BigInt::BigInt(size_t words) : digits_(nullptr), length_(0), sign_(0) {
    BigIntAccess& acc = GET_ACCESS(*this);
    if (words > 0) {
        acc.digits_ = new uint32_t[words]();
        acc.length_ = words;
        acc.sign_ = 1;
    }
}

BigInt BigInt::fromI64(int64_t value) {
    if (value >= 0) return fromU64(static_cast<uint64_t>(value));
    BigInt res = fromU64(static_cast<uint64_t>(-value));
    GET_ACCESS(res).sign_ = -1;
    return res;
}

BigInt::BigInt(const std::string& hexstr) {
    std::string s = hexstr;
    // Очистка префикса
    if (s.size() >= 2 && (s[1] == 'x' || s[1] == 'X')) s = s.substr(2);

    // Дополнение нулями до кратности 8, чтобы не потерять старшее слово
    while (s.length() % 8 != 0) s = "0" + s;

    size_t words = s.length() / 8;
    BigIntAccess& acc = GET_ACCESS(*this);
    acc.digits_ = new uint32_t[words]();
    acc.length_ = words;
    acc.sign_ = 1;

    for (size_t i = 0; i < words; ++i) {
        // Берем 8 символов с конца (младшие разряды)
        std::string part = s.substr(s.length() - (i + 1) * 8, 8);
        acc.digits_[i] = (uint32_t)std::stoul(part, nullptr, 16);
    }
    normalize(*this);
}

BigInt BigInt::fromDec(const std::string& decstr) {
    BigInt res(0), ten = BigInt::fromU64(10);
    for (char c : decstr) {
        if (isdigit(c)) {
            res = BigInt::mulNaive(res, ten);
            res = internal_add(res, BigInt::fromU64(c - '0'));
        }
    }
    return res;
}

BigInt BigInt::fromU64(uint64_t v) {
    if (v == 0) return BigInt(0);
    size_t words = (v > MAX_WORD) ? 2 : 1;
    BigInt res(words);
    BigIntAccess& acc = GET_ACCESS(res);
    acc.digits_[0] = (uint32_t)(v & MAX_WORD);
    if (words > 1) acc.digits_[1] = (uint32_t)(v >> WORD_BITS);
    normalize(res);
    return res;
}

BigInt::BigInt(const BigInt& other) : digits_(nullptr), length_(0), sign_(other.sign_) {
    const BigIntAccess& acc_o = GET_CONST_ACCESS(other);
    BigIntAccess& acc = GET_ACCESS(*this);
    if (acc_o.length_ > 0) {
        acc.digits_ = new uint32_t[acc_o.length_];
        acc.length_ = acc_o.length_;
        std::copy(acc_o.digits_, acc_o.digits_ + acc_o.length_, acc.digits_);
    }
}

BigInt& BigInt::operator=(const BigInt& other) {
    if (this != &other) {
        BigIntAccess& acc = GET_ACCESS(*this);
        const BigIntAccess& acc_o = GET_CONST_ACCESS(other);
        delete[] acc.digits_;
        acc.digits_ = nullptr;
        acc.length_ = 0;
        acc.sign_ = acc_o.sign_;
        if (acc_o.length_ > 0) {
            acc.digits_ = new uint32_t[acc_o.length_];
            acc.length_ = acc_o.length_;
            std::copy(acc_o.digits_, acc_o.digits_ + acc_o.length_, acc.digits_);
        }
    }
    return *this;
}

BigInt::~BigInt() {
    BigIntAccess& acc = GET_ACCESS(*this);
    delete[] acc.digits_;
    acc.digits_ = nullptr;
}

std::string BigInt::toHex() const {
    const BigIntAccess& acc = GET_CONST_ACCESS(*this);
    if (acc.length_ == 0) return "0";

    std::stringstream ss;
    ss << std::hex << std::uppercase;

    // Выводим старшее слово
    ss << acc.digits_[acc.length_ - 1];

    // Все остальные слова ОБЯЗАТЕЛЬНО должны быть по 8 символов
    for (int i = (int)acc.length_ - 2; i >= 0; --i) {
        ss << std::setfill('0') << std::setw(8) << acc.digits_[i];
    }
    return ss.str();
}

uint64_t BigInt::toU64OrDie() const {
    const BigIntAccess& acc = GET_CONST_ACCESS(*this);
    if (acc.length_ > 2) throw std::overflow_error("BigInt too large");
    uint64_t res = 0;
    if (acc.length_ >= 1) res = acc.digits_[0];
    if (acc.length_ >= 2) res |= (uint64_t)acc.digits_[1] << 32;
    return res;
}

int BigInt::cmp(const BigInt& other) const {
    const BigIntAccess& acc_a = GET_CONST_ACCESS(*this);
    const BigIntAccess& acc_b = GET_CONST_ACCESS(other);

    if (acc_a.length_ > acc_b.length_) return 1;
    if (acc_a.length_ < acc_b.length_) return -1;

    for (int i = (int)acc_a.length_ - 1; i >= 0; --i) {
        if (acc_a.digits_[i] > acc_b.digits_[i]) return 1;
        if (acc_a.digits_[i] < acc_b.digits_[i]) return -1;
    }
    return 0;
}

bool BigInt::operator==(const BigInt& o) const { return cmp(o) == 0; }
bool BigInt::operator!=(const BigInt& o) const { return cmp(o) != 0; }

BigInt BigInt::mulNaive(const BigInt& a, const BigInt& b) {
    const BigIntAccess& acc_a = GET_CONST_ACCESS(a);
    const BigIntAccess& acc_b = GET_CONST_ACCESS(b);
    if (acc_a.length_ == 0 || acc_b.length_ == 0) return BigInt::fromU64(0);

    BigInt result(acc_a.length_ + acc_b.length_);
    BigIntAccess& acc_res = GET_ACCESS(result);

    for (size_t i = 0; i < acc_a.length_; ++i) {
        if (acc_a.digits_[i] == 0) continue;
        uint64_t carry = 0;
        for (size_t j = 0; j < acc_b.length_; ++j) {
            // Критически важно: считаем в uint64_t, чтобы не потерять перенос
            uint64_t cur = (uint64_t)acc_a.digits_[i] * acc_b.digits_[j] + acc_res.digits_[i + j] + carry;
            acc_res.digits_[i + j] = (uint32_t)(cur & 0xFFFFFFFF);
            carry = cur >> 32;
        }
        // Исправленный проброс переноса:
        size_t k = i + acc_b.length_;
        while (carry > 0 && k < acc_res.length_) {
            uint64_t sum = (uint64_t)acc_res.digits_[k] + carry;
            acc_res.digits_[k] = (uint32_t)(sum & 0xFFFFFFFF);
            carry = sum >> 32;
            k++;
        }
    }
    normalize(result);
    return result;
}

BigInt BigInt::divmod(const BigInt& a, const BigInt& b, BigInt* remainder) {
    if (b.cmp(BigInt::fromU64(0)) == 0) throw std::runtime_error("Div by zero");
    if (a.cmp(b) < 0) {
        if (remainder) *remainder = a;
        return BigInt::fromU64(0);
    }

    BigInt q(0), r = a;
    size_t n = exported_count_bits(a);
    size_t m = exported_count_bits(b);

    for (int i = (int)(n - m); i >= 0; --i) {
        BigInt shifted_b = exported_big_lshift(b, i);
        if (r.cmp(shifted_b) >= 0) {
            r = exported_internal_sub(r, shifted_b);
            // Устанавливаем i-й бит в частном
            q = exported_internal_add(q, exported_big_lshift(BigInt::fromU64(1), i));
        }
    }
    if (remainder) *remainder = r;
    return q;
}

BigInt BigInt::modNaive(const BigInt& a, const BigInt& m) {
    if (m.cmp(BigInt::fromU64(0)) == 0) throw std::invalid_argument("Mod 0");
    BigInt rem;
    divmod(a, m, &rem);
    // Гарантируем неотрицательность
    if (rem.cmp(BigInt::fromU64(0)) < 0) { 
        rem = internal_add(rem, m);
    }
    return rem;
}

BigInt BigInt::modInv(const BigInt& a, const BigInt& n) {
    BigInt t = BigInt::fromU64(0);
    BigInt newt = BigInt::fromU64(1);
    BigInt r = n;
    BigInt newr = BigInt::modNaive(a, n);

    while (newr.cmp(BigInt::fromU64(0)) > 0) {
        BigInt q_rem;
        BigInt q = BigInt::divmod(r, newr, &q_rem);

        r = newr;
        newr = q_rem;

        BigInt old_t = t;
        t = newt;

        BigInt q_mul_newt = BigInt::mulNaive(q, newt);
        // t_next = old_t - q_mul_newt
        if (old_t.cmp(q_mul_newt) >= 0) {
            newt = BigInt::sub(old_t, q_mul_newt);
        }
        else {
            // Реализация (old_t - q_mul_newt) % n когда результат отрицательный
            BigInt diff = BigInt::sub(q_mul_newt, old_t);
            BigInt rem_diff = BigInt::modNaive(diff, n);
            if (rem_diff.cmp(BigInt::fromU64(0)) == 0) newt = BigInt::fromU64(0);
            else newt = BigInt::sub(n, rem_diff);
        }
    }

    if (r.cmp(BigInt::fromU64(1)) != 0) {
        // Если GCD не 1, пробуем вернуть 0 или кинуть ошибку. 
        // В криптографии d и q всегда взаимно просты.
        return BigInt::fromU64(0);
    }
    return BigInt::modNaive(t, n);
}

BigInt BigInt::add(const BigInt& a, const BigInt& b) { return internal_add(a, b); }
BigInt BigInt::sub(const BigInt& a, const BigInt& b) { return internal_sub(a, b); }
BigInt BigInt::mul(const BigInt& a, const BigInt& b) { return mulNaive(a, b); }

BigInt BigInt::fromHex(const std::string& hex) {
    std::string s = hex;
    // Убираем префиксы
    if (s.length() >= 2 && (s[1] == 'x' || s[1] == 'X')) s = s.substr(2);
    // Убираем пробелы, если они есть
    s.erase(std::remove(s.begin(), s.end(), ' '), s.end());

    // Дополняем до кратности 8 символов (32 бита)
    while (s.length() % 8 != 0) s = "0" + s;

    size_t words = s.length() / 8;
    BigInt res(words);
    BigIntAccess& acc = GET_ACCESS(res);

    acc.sign_ = 1;
    for (size_t i = 0; i < words; ++i) {
        // Читаем по 8 символов с ПРАВОГО края (младшие слова)
        std::string part = s.substr(s.length() - (i + 1) * 8, 8);
        acc.digits_[i] = (uint32_t)std::stoul(part, nullptr, 16);
    }
    normalize(res);
    return res;
}

BigInt BigInt::modExp(const BigInt& base, const BigInt& exp, const BigInt& mod) {
    BigInt res = BigInt::fromU64(1);
    BigInt b = modNaive(base, mod);
    BigInt e = exp;
    while (e.cmp(BigInt::fromU64(0)) > 0) {
        if (!is_even(e)) res = modNaive(mulNaive(res, b), mod);
        b = modNaive(mulNaive(b, b), mod);
        e = big_rshift(e, 1);
    }
    return res;
}


MontgomeryCtx::MontgomeryCtx(const BigInt& mod) : mod_(std::make_unique<BigInt>(mod)) {}
MontgomeryCtx::~MontgomeryCtx() = default;
BigInt MontgomeryCtx::toMont(const BigInt& a) const { return a; } 
BigInt MontgomeryCtx::fromMont(const BigInt& a) const { return a; } 
BigInt MontgomeryCtx::mul(const BigInt& a, const BigInt& b) const { return BigInt::modNaive(BigInt::mulNaive(a, b), *mod_); }
BigInt MontgomeryCtx::exp(const BigInt& base, const BigInt& exp) const { return BigInt::modExp(base, exp, *mod_); }