#ifndef CONSOLE_APP_HPP
#define CONSOLE_APP_HPP
#include "bign.hpp"
#include <string>
#include <vector>
#include <memory>

class ConsoleApp {
private:
    // Основные параметры
    CurveParams curveParams;

    // Текущие ключи
    PrivateKey privateKey;
    PublicKey publicKey;

    // Текущая подпись
    Signature signature;

    // Сообщение
    std::vector<uint8_t> currentMessage;

    // Путь для сохранения файлов
    std::string savePath;

    // Вспомогательные функции
    void printMenu() const;
    void printHex(const std::vector<uint8_t>& data, const std::string& label) const;
    void printBigInt(const BigInt& value, const std::string& label) const;
    void printECPoint(const ECPoint& point, const std::string& label) const;

    // Основные функции меню
    void demoKeyGeneration();
    void demoSigning();
    void demoVerification();
    void demoFileOperations();
    void demoTestsFromStandard();

    // Работа с файлами
    bool saveToFile(const std::string& filename, const std::vector<uint8_t>& data) const;
    std::vector<uint8_t> loadFromFile(const std::string& filename) const;
    bool saveSignatureToFile(const std::string& filename) const;
    bool loadSignatureFromFile(const std::string& filename);

    // Тесты из стандарта
    void runTestFromAppendixG() const;

public:
    
    ConsoleApp(const std::string& savePath = "./");

    void run();
    void setSavePath(const std::string& path) { savePath = path; }
};

#endif // CONSOLE_APP_HPP