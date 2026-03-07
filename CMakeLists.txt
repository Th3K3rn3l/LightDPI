cmake_minimum_required(VERSION 3.10)
project(LightDPI)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Флаги оптимизации для релизной сборки
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra -Wpedantic -O3")

find_library(PCAP_LIB pcap)
if(NOT PCAP_LIB)
    message(FATAL_ERROR "libpcap not found! Install it using 'sudo apt install libpcap-dev'")
endif()

add_executable(sniffer main.cpp Sniffer.cpp)
# Линковка обязательна для корректной сборки
target_link_libraries(sniffer ${PCAP_LIB})
