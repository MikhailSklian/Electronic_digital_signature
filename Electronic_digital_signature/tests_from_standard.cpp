#include "tests_from_standard.hpp"
#include "bign_internal.hpp"
#include <iostream>
#include <iomanip>

using namespace std;

static std::vector<uint8_t> hexStringToBytes(const std::string& hex) {
    std::vector<uint8_t> bytes;
    for (unsigned int i = 0; i < hex.length(); i += 2) {
        std::string byteString = hex.substr(i, 2);
        uint8_t byte = (uint8_t)strtol(byteString.c_str(), nullptr, 16);
        bytes.push_back(byte);
    }
    return bytes;
}

TestsFromStandard::TestsFromStandard() {
    initTestVectors();
}

void TestsFromStandard::initTestVectors() {
    // Тест из Приложения Г.1, Г.2
    TestVector test1;
    test1.name = "Тест из Приложения Г (СТБ 34.101.45, l=128)";

    // Сообщение X из таблицы Г.2
    test1.message = "B194BAC80A08F53B366D008E58";

    // Данные в формате СТБ (Little-Endian)
    test1.private_key_hex = "1F66B5B84B7339674533F0329C74F21834281FED0732429E0C79235FC273E269";
    test1.public_key_x_hex = "BD1A5650179D79E03FCEE49D4C2BD5DDF54CE46D0CF11E4FF87BF7A890857FD0";
    test1.public_key_y_hex = "7AC6A60361E8C8173491686D461B2826190C2EDA5909054A9AB84D2AB9D99A90";

    testVectors.push_back(test1);
}

bool TestsFromStandard::runSingleTest(const TestVector& test) {
    cout << "\n--- " << test.name << " ---" << endl;

    try {
        CurveParams params;
        params.init(); // Использует l=128
        EllipticCurve ec(params.p, params.a, params.b);

        // Загружаем ключи (fromSTBHex правильно развернет Little-Endian)
        BigInt d = fromSTBHex(test.private_key_hex);
        BigInt expQx = fromSTBHex(test.public_key_x_hex);
        BigInt expQy = fromSTBHex(test.public_key_y_hex);

        cout << "1. Проверка генерации открытого ключа... ";
        ECPoint Q = ec.scalarMultiply(d, params.G);

        if (Q.x == expQx && Q.y == expQy) {
            cout << "OK (совпадает с Г.1)" << endl;
        }
        else {
            cout << "ОШИБКА!" << endl;
            cout << "Ожидалось X: " << test.public_key_x_hex << endl;
            cout << "Получено X:  " << toSTBHex(Q.x) << endl;
            return false;
        }

        cout << "2. Проверка цикла Подпись -> Проверка... ";
        vector<uint8_t> msg = hexStringToBytes(test.message);

        PrivateKey sk; sk.x = d;
        PublicKey pk;  pk.Y = Q;
        Signature sig;

        if (!Bign::sign(params, sk, msg.data(), msg.size(), sig)) {
            cout << "Ошибка при подписании!" << endl;
            return false;
        }

        if (Bign::verify(params, pk, msg.data(), msg.size(), sig)) {
            cout << "OK (валидна)" << endl;
        }
        else {
            cout << "ОШИБКА (подпись не прошла проверку)!" << endl;
            return false;
        }

        return true;
    }
    catch (const std::exception& e) {
        cout << "Исключение: " << e.what() << endl;
        return false;
    }
}

bool TestsFromStandard::runNegativeTest() {
    cout << "\n--- Тест на подделку сообщения ---" << endl;
    CurveParams params;
    params.init();

    PrivateKey sk; PublicKey pk;
    Bign::generate_keypair(params, sk, pk);

    string text = "Original Message";
    vector<uint8_t> msg(text.begin(), text.end());
    Signature sig;
    Bign::sign(params, sk, msg.data(), msg.size(), sig);

    // Меняем одну букву
    text[0] = 'o';
    vector<uint8_t> fakeMsg(text.begin(), text.end());

    cout << "Проверка измененного сообщения: ";
    if (!Bign::verify(params, pk, fakeMsg.data(), fakeMsg.size(), sig)) {
        cout << "УСПЕХ (отвергнуто)" << endl;
        return true;
    }
    else {
        cout << "ПРОВАЛ (подделка принята!)" << endl;
        return false;
    }
}

void TestsFromStandard::runAllTests() {
    int passed = 0;
    for (const auto& v : testVectors) {
        if (runSingleTest(v)) passed++;
    }
    if (runNegativeTest()) passed++;

    cout << "\nИТОГ: Пройдено " << passed << " из " << (testVectors.size() + 1) << " тестов." << endl;
}