#include "Sniffer.hpp"
#include <iostream>
#include <iomanip>
#include <algorithm>
#include <cstring>
#include <netinet/in.h>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <arpa/inet.h>

Sniffer::Sniffer(const std::string& interface, const std::vector<std::string>& filters) 
    : interfaceName(interface), targetProtocols(filters) {
    
    char errbuf[PCAP_ERRBUF_SIZE];
    handle = pcap_open_live(interfaceName.c_str(), 65535, 1, 50, errbuf);
    if (handle == nullptr) {
        throw std::runtime_error("Не удалось открыть устройство " + interfaceName + ": " + errbuf);
    }

    // Определение смещения DataLink слоя (необходимо для поддержки интерфейса 'any' в Linux)
    int dlt = pcap_datalink(handle);
    if (dlt == DLT_EN10MB) {
        linkHeaderLen = 14; 
    } else if (dlt == DLT_LINUX_SLL) {
        linkHeaderLen = 16; 
    } else if (dlt == DLT_NULL) {
        linkHeaderLen = 4;  
    } else {
        std::cerr << "Предупреждение: Неизвестный DLT (" << dlt << "), используется смещение по умолчанию." << std::endl;
        linkHeaderLen = 14;
    }
}

Sniffer::~Sniffer() {
    if (handle) pcap_close(handle);
}

void Sniffer::start() {
    std::cout << ">>> Запуск мониторинга трафика на интерфейсе " << interfaceName << "..." << std::endl;
    running = true;
    pcap_loop(handle, -1, Sniffer::packetHandler, reinterpret_cast<u_char*>(this));
}

void Sniffer::stop() {
    if (handle && running) {
        pcap_breakloop(handle);
        running = false;
    }
}

void Sniffer::packetHandler(u_char* userData, const struct pcap_pkthdr* pkthdr, const u_char* packet) {
    auto* sniffer = reinterpret_cast<Sniffer*>(userData);
    sniffer->processPacket(pkthdr, packet);
}

/**
 * Извлечение домена SNI из пакета TLS Client Hello.
 * Реализованы строгие проверки границ буфера (bounds checking).
 */
static std::string extractSNI(const u_char* data, uint32_t len) {
    if (len < 44 || data[0] != 0x16) return ""; 

    uint32_t pos = 5; 
    if (pos + 1 > len || data[pos] != 0x01) return ""; 
    
    pos = 43; 
    if (pos + 1 > len) return "";
    pos += 1 + data[pos]; 

    if (pos + 2 > len) return "";
    uint16_t cipherLen = (data[pos] << 8) | data[pos+1];
    pos += 2 + cipherLen; 

    if (pos + 1 > len) return "";
    pos += 1 + data[pos]; 

    if (pos + 2 > len) return "";
    uint16_t extLen = (data[pos] << 8) | data[pos+1];
    pos += 2;
    uint32_t extEnd = pos + extLen;

    while (pos + 4 <= extEnd && pos + 4 <= len) {
        uint16_t type = (data[pos] << 8) | data[pos+1];
        uint16_t length = (data[pos+2] << 8) | data[pos+3];
        pos += 4;
        
        if (pos + length > len || pos + length > extEnd) break;

        if (type == 0x0000 && length >= 5) {
            if (data[pos+2] == 0x00) { 
                uint16_t nameLen = (data[pos+3] << 8) | data[pos+4];
                if (pos + 5 + nameLen <= pos + length) {
                    return std::string(reinterpret_cast<const char*>(data + pos + 5), nameLen);
                }
            }
        }
        pos += length;
    }
    return "";
}

/**
 * Безопасное извлечение доменного имени из структуры DNS-запроса/ответа.
 */
static std::string extractDNSQuery(const u_char* payload, uint32_t len) {
    if (len < 13) return ""; 
    
    uint32_t pos = 12; // Пропуск 12 байт стандартного DNS заголовка
    std::string domain = "";
    int jumps = 0; 
    
    // Защита от бесконечного цикла по битым указателям
    while (pos < len && payload[pos] != 0 && jumps < 10) {
        uint8_t labelLen = payload[pos];
        
        if ((labelLen & 0xC0) == 0xC0) break;
        if (pos + 1 + labelLen >= len) break; 
        
        if (!domain.empty()) domain += ".";
        domain.append(reinterpret_cast<const char*>(payload + pos + 1), labelLen);
        
        pos += labelLen + 1;
        jumps++;
    }
    return domain;
}

bool Sniffer::matchesFilter(const std::string& appName) const {
    if (targetProtocols.empty()) return true;

    std::string appUpper = appName;
    std::transform(appUpper.begin(), appUpper.end(), appUpper.begin(), ::toupper);

    for (const auto& target : targetProtocols) {
        if (appUpper.find(target) != std::string::npos) return true;
        if (target == "TLS" && appUpper.find("SNI") != std::string::npos) return true;
    }
    return false;
}

void Sniffer::processPacket(const struct pcap_pkthdr* pkthdr, const u_char* packet) {
    if (pkthdr->caplen < static_cast<uint32_t>(linkHeaderLen)) return; 

    uint32_t l3Offset = linkHeaderLen;
    uint16_t etherType = 0;

    if (linkHeaderLen == 14) {
        struct ethhdr* eth = reinterpret_cast<struct ethhdr*>(const_cast<u_char*>(packet));
        etherType = ntohs(eth->h_proto);
        
        // Поддержка VLAN тегов (802.1Q)
        if (etherType == 0x8100) { 
            l3Offset += 4;
            if (pkthdr->caplen < l3Offset + 20) return; 
            etherType = ntohs(*reinterpret_cast<const uint16_t*>(packet + 16));
        }
    } else if (linkHeaderLen == 16) {
        etherType = ntohs(*reinterpret_cast<const uint16_t*>(packet + 14));
    }

    if (etherType != ETH_P_IP) return;
    if (pkthdr->caplen < l3Offset + sizeof(struct iphdr)) return;
    
    struct iphdr* ip = reinterpret_cast<struct iphdr*>(const_cast<u_char*>(packet + l3Offset));
    if (ip->ihl < 5) return;
    
    uint32_t ipHeaderLen = ip->ihl * 4;
    uint32_t l4Offset = l3Offset + ipHeaderLen;

    uint16_t sPort = 0, dPort = 0;

    if (ip->protocol == IPPROTO_TCP && pkthdr->caplen >= l4Offset + sizeof(struct tcphdr)) {
        struct tcphdr* tcp = reinterpret_cast<struct tcphdr*>(const_cast<u_char*>(packet + l4Offset));
        sPort = ntohs(tcp->source);
        dPort = ntohs(tcp->dest);
        l4Offset += (tcp->doff * 4);
    } 
    else if (ip->protocol == IPPROTO_UDP && pkthdr->caplen >= l4Offset + sizeof(struct udphdr)) {
        struct udphdr* udp = reinterpret_cast<struct udphdr*>(const_cast<u_char*>(packet + l4Offset));
        sPort = ntohs(udp->source);
        dPort = ntohs(udp->dest);
        l4Offset += 8;
    } 
    else if (ip->protocol == IPPROTO_ICMP && pkthdr->caplen >= l4Offset + 8) {
        l4Offset += 8;
    } else {
        return;
    }

    if (l4Offset > pkthdr->caplen) return;

    FlowKey sessionKey(ip->saddr, ip->daddr, sPort, dPort, ip->protocol);
    std::string appName = "Unknown";

    {
        std::lock_guard<std::mutex> lock(statsMutex);
        auto& stats = flowTable[sessionKey];
        stats.bytes += pkthdr->len;
        stats.packets++;

        // Ограничение глубины анализа (осматриваем только первые 10 пакетов)
        constexpr uint8_t MAX_INSPECTION_PACKETS = 10;
        
        if (stats.detectedAppName == "Unknown" && stats.inspectionCount < MAX_INSPECTION_PACKETS) {
            if (pkthdr->caplen > l4Offset) {
                stats.inspectionCount++;
                appName = detectApplication(packet + l4Offset, pkthdr->caplen - l4Offset, ip->protocol);
                if (appName != "Unknown") {
                    stats.detectedAppName = appName;
                }
            }
        } else {
            appName = stats.detectedAppName;
        }
    }

    if (!matchesFilter(appName)) return;   

    char sIp[INET_ADDRSTRLEN], dIp[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip->saddr, sIp, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &ip->daddr, dIp, INET_ADDRSTRLEN);

    std::string protoChain = "IP";
    if (ip->protocol == IPPROTO_TCP) protoChain += "/TCP";
    else if (ip->protocol == IPPROTO_UDP) protoChain += "/UDP";
    else if (ip->protocol == IPPROTO_ICMP) protoChain += "/ICMP";
    
    if (!appName.empty() && appName != "Unknown") protoChain += "/" + appName;
    
    std::cout << "[" << std::left << std::setw(12) << protoChain << "] " 
              << sIp << ":" << sPort << " -> " 
              << dIp << ":" << dPort 
              << " (" << pkthdr->len << " bytes)" << std::endl;
}

std::string Sniffer::detectApplication(const u_char* payload, uint32_t length, uint8_t protocol) {
    if (protocol == IPPROTO_ICMP) return "Ping/ICMP";
    if (length == 0) return "Unknown";

    // Эвристики для текстовых протоколов
    if (length >= 4) {
        if (std::memcmp(payload, "SSH-", 4) == 0) return "SSH";
        
        if (std::memcmp(payload, "GET ", 4) == 0 ||
            std::memcmp(payload, "POST", 4) == 0 ||
            std::memcmp(payload, "HTTP", 4) == 0 ||
            std::memcmp(payload, "PUT ", 4) == 0 ||
            std::memcmp(payload, "HEAD", 4) == 0) return "HTTP";

        if (std::memcmp(payload, "HELO", 4) == 0 || 
            std::memcmp(payload, "EHLO", 4) == 0 ||
            (length >= 10 && std::memcmp(payload, "MAIL FROM:", 10) == 0)) return "SMTP";

        if (std::memcmp(payload, "USER ", 5) == 0 || 
            std::memcmp(payload, "PASS ", 5) == 0 ||
            std::memcmp(payload, "QUIT", 4) == 0) return "FTP/POP3"; 

        if (std::memcmp(payload, "+OK", 3) == 0) return "POP3";
        if (std::memcmp(payload, "* OK", 4) == 0) return "IMAP";
    }

    // TLS ClientHello & SNI
    if (length >= 6 && payload[0] == 0x16 && payload[1] == 0x03) {
        std::string sni = extractSNI(payload, length);
        if (!sni.empty()) return "SNI: " + sni;
        return "TLS";
    }

    // Эвристики для UDP протоколов
    if (protocol == IPPROTO_UDP) {
        // WireGuard
        if (length == 148 || length == 92 || length == 32) {
            if ((payload[0] >= 1 && payload[0] <= 4) && 
                 payload[1] == 0x00 && payload[2] == 0x00 && payload[3] == 0x00) {
                return "WireGuard";
            }
        }

        // IKEv2 / IPsec
        if (length >= 28) {
            uint32_t ikeLen = (payload[24] << 24) | (payload[25] << 16) | (payload[26] << 8) | payload[27];
            if (ikeLen == length) {
                uint8_t version = payload[17];
                if (version == 0x20 || version == 0x10) return "IKE/IPsec";
            }
        }

        // DNS / mDNS / NetBIOS
        if (length >= 12 && length <= 512) {
            uint16_t flags   = (payload[2] << 8) | payload[3];
            uint16_t qdcount = (payload[4] << 8) | payload[5];
            uint16_t ancount = (payload[6] << 8) | payload[7];
            uint16_t nscount = (payload[8] << 8) | payload[9];
            
            bool isDNS = false;
            if ((flags & 0x8000) == 0 && qdcount > 0 && qdcount <= 5 && ancount == 0 && nscount == 0) isDNS = true;
            if ((flags & 0x8000) != 0 && qdcount <= 5 && ancount > 0 && ancount <= 50) isDNS = true;
            
            if (isDNS) {
                std::string domain = extractDNSQuery(payload, length);
                if (!domain.empty()) return "DNS: " + domain; 
                return "DNS";
            }
        }

        // SSDP (Universal Plug and Play)
        if (length >= 8) {
            if (std::memcmp(payload, "M-SEARCH", 8) == 0 || 
                std::memcmp(payload, "NOTIFY *", 8) == 0 ||
                std::memcmp(payload, "HTTP/1.1", 8) == 0) { 
                return "SSDP";
            }
        }

        // BitTorrent uTP
        if (length >= 20) {
            uint8_t type_ver = payload[0];
            if ((type_ver & 0x0F) == 1 && (type_ver >> 4) <= 4) { 
                return "BitTorrent uTP";
            }
        }
    }

    return "Unknown";
}

void Sniffer::printStatistics() const {
    std::lock_guard<std::mutex> lock(statsMutex);
    std::cout << "\n" << std::string(100, '=') << std::endl;
    std::cout << " FINAL DPI FLOW REPORT (BIDIRECTIONAL)" << std::endl;
    std::cout << std::string(100, '=') << std::endl;
    std::cout << std::left << std::setw(22) << "Endpoint A" << std::setw(22) << "Endpoint B" 
              << std::setw(30) << "Application" << std::setw(10) << "Pkts" << "Volume" << std::endl;

    std::vector<std::pair<FlowKey, FlowStats>> sorted(flowTable.begin(), flowTable.end());
    std::sort(sorted.begin(), sorted.end(),[](const auto& a, const auto& b) {
        return a.second.bytes > b.second.bytes;
    });

    int count = 0;
    for (const auto& [key, stats] : sorted) {
        if (!matchesFilter(stats.detectedAppName)) continue;
        if (++count > 20) break;
        
        char sa[INET_ADDRSTRLEN], sb[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &key.srcIp, sa, INET_ADDRSTRLEN);
        inet_ntop(AF_INET, &key.dstIp, sb, INET_ADDRSTRLEN);
        
        std::cout << std::left << std::setw(22) << (std::string(sa) + ":" + std::to_string(key.srcPort))
                  << std::setw(22) << (std::string(sb) + ":" + std::to_string(key.dstPort))
                  << std::setw(30) << stats.detectedAppName 
                  << std::setw(10) << stats.packets 
                  << std::fixed << std::setprecision(2) << (double)stats.bytes / 1024.0 << " KB" << std::endl;
    }
}
