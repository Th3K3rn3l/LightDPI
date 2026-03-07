#include <iostream>
#include <csignal>
#include <memory>
#include <vector>
#include <algorithm>
#include "Sniffer.hpp"

// Глобальный указатель для корректного перехвата прерываний
static std::unique_ptr<Sniffer> g_sniffer;

void signalHandler(int signum) {
    std::cout << "\nПолучен сигнал прерывания (" << signum << "), завершение работы..." << std::endl;
    if (g_sniffer) {
        g_sniffer->stop();
    }
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Использование: " << argv[0] << " <интерфейс> [-протокол1] [-протокол2] ..." << std::endl;
        std::cerr << "Пример: " << argv[0] << " eth0 -http -dns -ssh" << std::endl;
        return EXIT_FAILURE;
    }

    std::string interface = argv[1];
    std::vector<std::string> filters;

    // Парсинг аргументов-фильтров (L7)
    for (int i = 2; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg.length() > 1 && arg[0] == '-') {
            std::string proto = arg.substr(1);
            std::transform(proto.begin(), proto.end(), proto.begin(), ::toupper);
            filters.push_back(proto);
        }
    }

    if (!filters.empty()) {
        std::cout << "Применены фильтры L7 DPI: ";
        for (const auto& f : filters) {
            std::cout << f << " ";
        }
        std::cout << std::endl;
    }

    try {
        g_sniffer = std::make_unique<Sniffer>(interface, filters);
        std::signal(SIGINT, signalHandler);
        
        g_sniffer->start();
        g_sniffer->printStatistics();

    } catch (const std::exception& e) {
        std::cerr << "Критическая ошибка: " << e.what() << std::endl;
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
