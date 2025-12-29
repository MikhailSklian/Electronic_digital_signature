#ifndef BELT_HASH_HPP
#define BELT_HASH_HPP

#include <cstdint>
#include <vector>
#include <string>
#include <stdexcept>
#include <memory>

class BeltHash {
private:
    // Внутренний контекст для belt-block
    class BeltBlockCipher {
    private:
        uint32_t key[8];  // 256-битный ключ

        // Таблица подстановки H (Таблица 2 из стандарта)
        static const uint8_t H[256];

        // Вспомогательные функции
        static uint32_t rotl32(uint32_t x, int r);
        static uint32_t toUint32LE(const uint8_t* b);
        static void fromUint32LE(uint32_t v, uint8_t* b);

        // Преобразования G5, G13, G21
        static uint32_t G5(uint32_t u);
        static uint32_t G13(uint32_t u);
        static uint32_t G21(uint32_t u);

        // Арифметика по модулю 2^32
        static inline uint32_t addMod32(uint32_t a, uint32_t b) { return a + b; }
        static inline uint32_t subMod32(uint32_t a, uint32_t b) { return a - b; }

    public:
        BeltBlockCipher(const uint8_t key[32]);
        void encryptBlock(const uint8_t in[16], uint8_t out[16]) const;
        void decryptBlock(const uint8_t in[16], uint8_t out[16]) const;
    };

    std::unique_ptr<BeltBlockCipher> cipher;
    std::vector<uint8_t> buffer;
    uint64_t totalBits;

    void processBlock(const uint8_t* block);
    void padMessage();

public:
    BeltHash();

    void update(const uint8_t* data, size_t length);
    void update(const std::string& str);
    void update(const std::vector<uint8_t>& data);

    std::vector<uint8_t> finalize();

    // Перегрузки для hash
    static std::vector<uint8_t> hash(const uint8_t* data, size_t length);
    static std::vector<uint8_t> hash(const std::string& str);
    static std::vector<uint8_t> hash(const std::vector<uint8_t>& data);

    static std::vector<uint8_t> getOID();
    std::vector<uint8_t> getOIDStatic();
    static bool libraryReady() { return true; }
};

#endif // BELT_HASH_HPP