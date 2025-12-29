#include "console_app.hpp"
#include <iostream>

using namespace std;

int main() {
    try {
        setlocale(LC_ALL, "Russian");

        ConsoleApp app("./");
        app.run();

        return 0;

    }
    catch (const std::exception& e) {
        std::cerr << "\nКРИТИЧЕСКАЯ ОШИБКА: " << e.what() << std::endl;
        std::cerr << "Программа не может продолжить работу." << std::endl;
        std::cout << "\nНажмите Enter для выхода...";
        std::cin.get();
        return 1;
    }
}