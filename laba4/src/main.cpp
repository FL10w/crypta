#include "DiffieHellman.h"
#include "PrimitiveRoots.h"
#include <boost/interprocess/exceptions.hpp>
#include <charconv>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
void help() {
    std::cout << "Laboratory 4\n"
              << "  laba4 roots N                   all primitive roots modulo N\n"
              << "  laba4 roots-all [FILE]           all n=2..100000 (about 1.2 GB)\n"
              << "  laba4 alice [SESSION] [SECONDS]  first process (default: demo, 60)\n"
              << "  laba4 bob   [SESSION] [SECONDS]  second process, after Alice\n"
              << "  laba4 cleanup [SESSION]          remove a session after a forced stop\n"
              << "  laba4 help                       this help\n";
}

BigInteger parseNumber(const std::string& value) {
    if (value.empty() || value.find_first_not_of("0123456789") != std::string::npos) {
        throw std::invalid_argument("Expected a nonnegative decimal integer");
    }
    // Посимвольно: ведущий 0 не должен включать восьмеричную систему cpp_int.
    BigInteger number = 0;
    for (char digit : value) number = number * 10 + (digit - '0');
    return number;
}

void printRoots(const BigInteger& n) {
    const auto roots = findPrimitiveRoots(n);
    std::cout << "n=" << n << ", count=" << roots.size() << ":";
    if (roots.empty()) std::cout << " no primitive roots";
    for (const auto& root : roots) std::cout << ' ' << root;
    std::cout << '\n';
}

// Для большого файла преобразуем числа без накладных расходов форматирования потока.
void appendNumber(std::string& line, std::uint32_t value) {
    char digits[16];
    const auto result = std::to_chars(std::begin(digits), std::end(digits), value);
    line.append(digits, result.ptr);
}

void allRoots(const std::string& path) {
    std::ofstream output(path);
    if (!output) throw std::runtime_error("Cannot open output file: " + path);
    std::uint64_t total = 0;
    unsigned int withRoots = 0;
    std::string line;
    for (std::uint32_t n = 2; n <= 100000; ++n) {
        const auto roots = findPrimitiveRootsSmall(n);
        line.clear();
        appendNumber(line, n);
        line += ':';
        if (roots.empty()) line += " none";
        for (auto root : roots) {
            line += ' ';
            appendNumber(line, root);
        }
        line += '\n';
        output.write(line.data(), static_cast<std::streamsize>(line.size()));
        if (!output) throw std::runtime_error("Cannot write output file: " + path);
        total += roots.size();
        if (!roots.empty()) ++withRoots;
        if (n % 10000 == 0) std::cerr << "Computed through n=" << n << '\n';
    }
    output.close();
    if (!output) throw std::runtime_error("Cannot finish output file: " + path);
    std::cout << "Computed every n=2..100000\nModuli with roots: " << withRoots
              << "\nTotal roots: " << total << "\nSaved: " << path << '\n';
}
} // namespace

int main(int argc, char* argv[]) {
    try {
        const std::string mode = argc > 1 ? argv[1] : "help";
        if (mode == "help" && argc <= 2) {
            help();
        } else if (mode == "roots" && argc == 3) {
            printRoots(parseNumber(argv[2]));
        } else if (mode == "roots-all" && argc <= 3) {
            allRoots(argc == 3 ? argv[2] : "build/roots_2_100000.txt");
        } else if ((mode == "alice" || mode == "bob") && argc <= 4) {
            const std::string session = argc >= 3 ? argv[2] : "demo";
            const BigInteger seconds = argc == 4 ? parseNumber(argv[3]) : BigInteger(60);
            if (seconds < 1 || seconds > 3600) {
                throw std::invalid_argument("Timeout must be 1..3600 seconds");
            }
            if (mode == "alice") DiffieHellman::runAlice(session, seconds.convert_to<unsigned int>());
            else DiffieHellman::runBob(session, seconds.convert_to<unsigned int>());
        } else if (mode == "cleanup" && argc <= 3) {
            const bool removed = DiffieHellman::cleanup(argc == 3 ? argv[2] : "demo");
            std::cout << (removed ? "Session removed\n" : "Session does not exist\n");
        } else {
            help();
            return 1;
        }
    } catch (const boost::interprocess::interprocess_exception& error) {
        std::cerr << "IPC error: " << error.what()
                  << "\nStart Alice first, then Bob with the same session name."
                  << "\nIf Alice was forcibly stopped, use: laba4 cleanup SESSION\n";
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
