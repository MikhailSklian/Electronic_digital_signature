#include "console_app.hpp"
#include "bign_internal.hpp"
#include "belt_hash.hpp"
#include <iostream>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <cctype>
#include <limits>
#include "tests_from_standard.hpp"

using namespace std;

ConsoleApp::ConsoleApp(const std::string& savePath) : savePath(savePath) {
    curveParams.init();

    // Инициализируем ключи нулевыми значениями
    privateKey.x = BigInt::fromU64(0);
    publicKey.Y.x = BigInt::fromU64(0);
    publicKey.Y.y = BigInt::fromU64(0);
    publicKey.Y.infinite = true;

    // Инициализируем подпись
    signature.r = BigInt::fromU64(0);
    signature.s = BigInt::fromU64(0);

    cout << "==================================================================" << endl;
    cout << "        Лабораторная работа №7: ЭЦП по стандарту СТБ 34.101.45     " << endl;
    cout << "==================================================================" << endl;
    cout << "Реализация алгоритма электронной цифровой подписи на основе" << endl;
    cout << "эллиптических кривых (схема Шнорра)" << endl;
    cout << "Используется уровень стойкости: 128 бит" << endl;
    cout << "Путь сохранения файлов: " << savePath << endl;
    cout << "==================================================================" << endl;
}

// Печать меню
void ConsoleApp::printMenu() const {
    cout << "\n=== МЕНЮ ===" << endl;
    cout << "1. Генерация ключевой пары" << endl;
    cout << "2. Подписание сообщения" << endl;
    cout << "3. Проверка подписи" << endl;
    cout << "4. Работа с файлами" << endl;
    cout << "5. Тесты из стандарта (Приложение Г)" << endl;
    cout << "6. Смена пути сохранения" << endl;
    cout << "0. Выход" << endl;
    cout << "Выберите действие: ";
}

// Печать вектора байт в hex
void ConsoleApp::printHex(const vector<uint8_t>& data, const string& label) const {
    cout << label << " (" << data.size() << " байт):" << endl;

    for (size_t i = 0; i < data.size(); i++) {
        cout << hex << setw(2) << setfill('0') << static_cast<int>(data[i]);
        if ((i + 1) % 16 == 0) cout << endl;
        else if ((i + 1) % 4 == 0) cout << " ";
    }

    if (data.size() % 16 != 0) cout << endl;
    cout << dec;
}

// Печать BigInt
void ConsoleApp::printBigInt(const BigInt& value, const string& label) const {
    cout << label << ": " << value.toHex() << endl;
}

// Печать точки эллиптической кривой
void ConsoleApp::printECPoint(const ECPoint& point, const string& label) const {
    if (point.infinite) {
        cout << label << ": Точка на бесконечности" << endl;
    }
    else {
        cout << label << ":" << endl;
        printBigInt(point.x, "  X");
        printBigInt(point.y, "  Y");
    }
}

// Демонстрация генерации ключей
void ConsoleApp::demoKeyGeneration() {
    cout << "\n=== ГЕНЕРАЦИЯ КЛЮЧЕВОЙ ПАРЫ ===" << endl;

    // Сначала проверим параметры кривой
    std::cout << "Проверка параметров кривой:\n";
    printBigInt(curveParams.p, "p");
    printBigInt(curveParams.a, "a");
    printBigInt(curveParams.b, "b");
    printECPoint(curveParams.G, "G");
    printBigInt(curveParams.q, "q");

    // Проверим, что G лежит на кривой
    try {
        EllipticCurve curve(curveParams.p, curveParams.a, curveParams.b);
        bool gOnCurve = curve.isPointOnCurve(curveParams.G.x, curveParams.G.y);
        std::cout << "G на кривой: " << (gOnCurve ? "ДА" : "НЕТ") << "\n";

        if (!gOnCurve) {
            std::cout << "ОШИБКА: Базовая точка G не на кривой!\n";
            return;
        }
    }
    catch (const std::exception& e) {
        std::cout << "Ошибка проверки кривой: " << e.what() << "\n";
        return;
    }

    // Генерируем ключи
    bool success = Bign::generate_keypair(curveParams, privateKey, publicKey);

    if (!success) {
        cout << "Ошибка при генерации ключей!" << endl;
        return;
    }

    // Выводим ключи
    printBigInt(privateKey.x, "Личный ключ (d)");
    printECPoint(publicKey.Y, "Открытый ключ (Q)");

    // Сохраняем ключи в файлы
    vector<uint8_t> privBytes = privateKey.to_bytes();
    vector<uint8_t> pubBytes = publicKey.to_bytes();

    if (saveToFile("private_key.bin", privBytes)) {
        cout << "Личный ключ сохранен в файл: " << savePath << "private_key.bin" << endl;
    }

    if (saveToFile("public_key.bin", pubBytes)) {
        cout << "Открытый ключ сохранен в файл: " << savePath << "public_key.bin" << endl;
    }

    cout << "Ключевая пара успешно сгенерирована!" << endl;
}

// Демонстрация подписания сообщения
void ConsoleApp::demoSigning() {
    cout << "\n=== ПОДПИСАНИЕ СООБЩЕНИЯ ===" << endl;

    // Проверяем, сгенерированы ли ключи
    if (privateKey.x.cmp(BigInt::fromU64(0)) == 0) {
        cout << "Сначала сгенерируйте ключевую пару (пункт 1 меню)!" << endl;
        return;
    }

    cout << "Выберите способ ввода сообщения:" << endl;
    cout << "1. Ввести с клавиатуры" << endl;
    cout << "2. Загрузить из файла" << endl;
    cout << "Выбор: ";

    int choice;
    cin >> choice;
    cin.ignore(numeric_limits<streamsize>::max(), '\n');

    if (choice == 1) {
        // Ввод с клавиатуры
        cout << "Введите сообщение для подписания: ";
        string message;
        getline(cin, message);

        currentMessage = vector<uint8_t>(message.begin(), message.end());
    }
    else if (choice == 2) {
        // Загрузка из файла
        cout << "Введите имя файла: ";
        string filename;
        cin >> filename;

        currentMessage = loadFromFile(filename);
        if (currentMessage.empty()) {
            cout << "Не удалось загрузить сообщение из файла!" << endl;
            return;
        }
        cout << "Загружено " << currentMessage.size() << " байт" << endl;
    }
    else {
        cout << "Неверный выбор!" << endl;
        return;
    }

    // Подписываем сообщение
    bool success = Bign::sign(curveParams, privateKey,
        currentMessage.data(), currentMessage.size(),
        signature);

    if (!success) {
        cout << "Ошибка при подписании сообщения!" << endl;
        return;
    }

    // Выводим подпись
    printBigInt(signature.r, "Подпись (r)");
    printBigInt(signature.s, "Подпись (s)");

    // Сохраняем подпись в файл
    if (saveSignatureToFile("signature.bin")) {
        cout << "Подпись сохранена в файл: " << savePath << "signature.bin" << endl;
    }

    // Сохраняем подписанное сообщение
    if (saveToFile("signed_message.bin", currentMessage)) {
        cout << "Подписанное сообщение сохранено в файл: " << savePath << "signed_message.bin" << endl;
    }

    cout << "Сообщение успешно подписано!" << endl;
}

// Демонстрация проверки подписи
void ConsoleApp::demoVerification() {
    cout << "\n=== ПРОВЕРКА ПОДПИСИ ===" << endl;

    if (publicKey.Y.infinite) {
        cout << "Сначала сгенерируйте или загрузите открытый ключ!" << endl;
        return;
    }

    cout << "Выберите способ загрузки данных:" << endl;
    cout << "1. Использовать текущие данные (из предыдущих операций)" << endl;
    cout << "2. Загрузить из файлов" << endl;
    cout << "Выбор: ";

    int choice;
    cin >> choice;

    if (choice == 2) {
        cout << "Введите имя файла с сообщением: ";
        string msgFile;
        cin >> msgFile;

        currentMessage = loadFromFile(msgFile);
        if (currentMessage.empty()) {
            cout << "Не удалось загрузить сообщение!" << endl;
            return;
        }

        cout << "Введите имя файла с подписью: ";
        string sigFile;
        cin >> sigFile;

        if (!loadSignatureFromFile(sigFile)) {
            cout << "Не удалось загрузить подпись!" << endl;
            return;
        }
    }
    else if (choice != 1) {
        cout << "Неверный выбор!" << endl;
        return;
    }

    bool isValid = Bign::verify(curveParams, publicKey,
        currentMessage.data(), currentMessage.size(),
        signature);

    if (isValid) {
        cout << "------------------------------------------" << endl;
        cout << "ПОДПИСЬ ВЕРНА!" << endl;

        string messageText(currentMessage.begin(), currentMessage.end());

        cout << "Подписанное сообщение:" << endl;
        if (messageText.length() > 100) {
            cout << ">>> " << messageText.substr(0, 100) << "... [обрезано]" << " <<<" << endl;
        }
        else {
            cout << ">>> " << messageText << " <<<" << endl;
        }
        cout << "------------------------------------------" << endl;
    }
    else {
        cout << "------------------------------------------" << endl;
        cout << "ПОДПИСЬ НЕВЕРНА!" << endl;
        cout << "Данные были изменены или использован неверный ключ." << endl;
        cout << "------------------------------------------" << endl;
    }

    printBigInt(signature.r, "Проверенная подпись (r)");
    printBigInt(signature.s, "Проверенная подпись (s)");

    vector<uint8_t> hash = BeltHash::hash(currentMessage);
    printHex(hash, "Хеш сообщения (belt-hash)");
}

// Демонстрация работы с файлами
void ConsoleApp::demoFileOperations() {
    cout << "\n=== РАБОТА С ФАЙЛАМИ ===" << endl;

    cout << "Доступные операции:" << endl;
    cout << "1. Сохранить текущие ключи" << endl;
    cout << "2. Загрузить ключи из файлов" << endl;
    cout << "3. Сохранить текущую подпись" << endl;
    cout << "4. Загрузить подпись из файла" << endl;
    cout << "5. Сохранить текущее сообщение" << endl;
    cout << "6. Загрузить сообщение из файла" << endl;
    cout << "Выбор: ";

    int choice;
    cin >> choice;

    switch (choice) {
    case 1: {
        // Сохранение ключей
        if (privateKey.x.cmp(BigInt::fromU64(0)) == 0) {
            cout << "Сначала сгенерируйте ключи!" << endl;
            break;
        }

        vector<uint8_t> privBytes = privateKey.to_bytes();
        vector<uint8_t> pubBytes = publicKey.to_bytes();

        if (saveToFile("private_key_export.bin", privBytes) &&
            saveToFile("public_key_export.bin", pubBytes)) {
            cout << "Ключи успешно сохранены!" << endl;
        }
        break;
    }
    case 2: {
        // Загрузка ключей
        cout << "Введите имя файла с личным ключом: ";
        string privFile;
        cin >> privFile;

        vector<uint8_t> privData = loadFromFile(privFile);
        if (!privData.empty()) {
            privateKey = PrivateKey::from_bytes(privData.data(), privData.size());
            cout << "Личный ключ загружен" << endl;
            printBigInt(privateKey.x, "Личный ключ");
        }

        cout << "Введите имя файла с открытым ключом: ";
        string pubFile;
        cin >> pubFile;

        vector<uint8_t> pubData = loadFromFile(pubFile);
        if (!pubData.empty()) {
            publicKey = PublicKey::from_bytes(pubData.data(), pubData.size());
            cout << "Открытый ключ загружен" << endl;
            printECPoint(publicKey.Y, "Открытый ключ");
        }
        break;
    }
    case 3: {
        // Сохранение подписи
        if (signature.r.cmp(BigInt::fromU64(0)) == 0 &&
            signature.s.cmp(BigInt::fromU64(0)) == 0) {
            cout << "Сначала создайте подпись!" << endl;
            break;
        }

        if (saveSignatureToFile("signature_export.bin")) {
            cout << "Подпись успешно сохранена!" << endl;
        }
        break;
    }
    case 4: {
        // Загрузка подписи
        cout << "Введите имя файла с подписью: ";
        string sigFile;
        cin >> sigFile;

        if (loadSignatureFromFile(sigFile)) {
            cout << "Подпись загружена" << endl;
            printBigInt(signature.r, "Подпись (r)");
            printBigInt(signature.s, "Подпись (s)");
        }
        break;
    }
    case 5: {
        // Сохранение сообщения
        if (currentMessage.empty()) {
            cout << "Сначала введите сообщение!" << endl;
            break;
        }

        if (saveToFile("message_export.bin", currentMessage)) {
            cout << "Сообщение успешно сохранено!" << endl;
        }
        break;
    }
    case 6: {
        // Загрузка сообщения
        cout << "Введите имя файла с сообщением: ";
        string msgFile;
        cin >> msgFile;

        currentMessage = loadFromFile(msgFile);
        if (!currentMessage.empty()) {
            cout << "Сообщение загружено (" << currentMessage.size() << " байт)" << endl;

            // Выводим первые 100 байт
            size_t previewSize = min<size_t>(currentMessage.size(), 100);
            cout << "Предпросмотр (первые " << previewSize << " байт):" << endl;
            for (size_t i = 0; i < previewSize; i++) {
                if (isprint(currentMessage[i])) {
                    cout << static_cast<char>(currentMessage[i]);
                }
                else {
                    cout << ".";
                }
            }
            cout << endl;
        }
        break;
    }
    default:
        cout << "Неверный выбор!" << endl;
    }
}

// Сохранение данных в файл
bool ConsoleApp::saveToFile(const string& filename, const vector<uint8_t>& data) const {
    try {
        string fullPath = savePath + filename;
        ofstream file(fullPath, ios::binary);

        if (!file.is_open()) {
            cerr << "Не удалось открыть файл для записи: " << fullPath << endl;
            return false;
        }

        file.write(reinterpret_cast<const char*>(data.data()), data.size());
        file.close();

        return true;
    }
    catch (const exception& e) {
        cerr << "Ошибка при сохранении файла: " << e.what() << endl;
        return false;
    }
}

// Загрузка данных из файла
vector<uint8_t> ConsoleApp::loadFromFile(const string& filename) const {
    try {
        string fullPath = savePath + filename;
        ifstream file(fullPath, ios::binary | ios::ate);

        if (!file.is_open()) {
            cerr << "Не удалось открыть файл: " << fullPath << endl;
            return {};
        }

        streamsize size = file.tellg();
        file.seekg(0, ios::beg);

        vector<uint8_t> buffer(size);
        if (!file.read(reinterpret_cast<char*>(buffer.data()), size)) {
            cerr << "Ошибка чтения файла: " << fullPath << endl;
            return {};
        }

        file.close();
        return buffer;
    }
    catch (const exception& e) {
        cerr << "Ошибка при загрузке файла: " << e.what() << endl;
        return {};
    }
}

// Сохранение подписи в файл
bool ConsoleApp::saveSignatureToFile(const string& filename) const {
    vector<uint8_t> sigData = signature.to_bytes();
    return saveToFile(filename, sigData);
}

// Загрузка подписи из файла
bool ConsoleApp::loadSignatureFromFile(const string& filename) {
    vector<uint8_t> sigData = loadFromFile(filename);
    if (sigData.empty()) {
        return false;
    }

    try {
        signature = Signature::from_bytes(sigData.data(), sigData.size());
        return true;
    }
    catch (const exception& e) {
        cerr << "Ошибка при загрузке подписи: " << e.what() << endl;
        return false;
    }
}

void ConsoleApp::runTestFromAppendixG() const {
    cout << "\n=== ТЕСТЫ ИЗ СТАНДАРТА СТБ 34.101.45 ===" << endl;

    TestsFromStandard tests;
    tests.runAllTests();
}

// Основной цикл приложения
void ConsoleApp::run() {
    int choice;

    do {
        printMenu();
        cin >> choice;

        // Очистка буфера ввода
        cin.ignore(numeric_limits<streamsize>::max(), '\n');

        switch (choice) {
        case 1:
            demoKeyGeneration();
            break;
        case 2:
            demoSigning();
            break;
        case 3:
            demoVerification();
            break;
        case 4:
            demoFileOperations();
            break;
        case 5:
            runTestFromAppendixG();
            break;
        case 6:
            cout << "Введите новый путь для сохранения файлов: ";
            getline(cin, savePath);
            if (savePath.back() != '/' && savePath.back() != '\\') {
                savePath += '/';
            }
            cout << "Путь сохранения изменен на: " << savePath << endl;
            break;
        case 0:
            cout << "Выход из программы..." << endl;
            break;
        default:
            cout << "Неверный выбор! Попробуйте снова." << endl;
        }

        if (choice != 0) {
            cout << "\nНажмите Enter для продолжения...";
            cin.get();
        }

    } while (choice != 0);
}