#pragma once

#include <pcap.h>
#include <string>
#include <unordered_map>
#include <vector>
#include <mutex>
#include <chrono>

/**
 * 5-tuple ключ для уникальной идентификации потока (Flow).
 * IP-адреса и порты нормализуются для двунаправленного (bidirectional) трекинга.
 */
struct FlowKey {
    uint32_t srcIp, dstIp;
    uint16_t srcPort, dstPort;
    uint8_t protocol;

    FlowKey(uint32_t sIp, uint32_t dIp, uint16_t sP, uint16_t dP, uint8_t proto) {
        if (sIp < dIp || (sIp == dIp && sP < dP)) {
            srcIp = sIp; dstIp = dIp; srcPort = sP; dstPort = dP;
        } else {
            srcIp = dIp; dstIp = sIp; srcPort = dP; dstPort = sP;
        }
        protocol = proto;
    }

    bool operator==(const FlowKey& other) const {
        return srcIp == other.srcIp && dstIp == other.dstIp &&
               srcPort == other.srcPort && dstPort == other.dstPort &&
               protocol == other.protocol;
    }
};

/**
 * Оптимизированный хэшер для FlowKey.
 */
struct FlowHasher {
    std::size_t operator()(const FlowKey& k) const {
        std::size_t h = 0;
        auto hash_combine = [&](auto val) {
            h ^= std::hash<decltype(val)>{}(val) + 0x9e3779b9 + (h << 6) + (h >> 2);
        };
        hash_combine(k.srcIp);
        hash_combine(k.dstIp);
        hash_combine(k.srcPort);
        hash_combine(k.dstPort);
        hash_combine(k.protocol);
        return h;
    }
};

struct FlowStats {
    uint64_t bytes = 0;
    uint64_t packets = 0;
    uint8_t inspectionCount = 0; // Защита от избыточного анализа глубокого Payload
    std::string detectedAppName = "Unknown";
    std::chrono::steady_clock::time_point startTime = std::chrono::steady_clock::now();
    std::chrono::steady_clock::time_point lastSeen = std::chrono::steady_clock::now();
};

class Sniffer {
public:
    Sniffer(const std::string& interface, const std::vector<std::string>& filters = {});
    ~Sniffer();

    void start();
    void stop();
    void printStatistics() const;

private:
    static void packetHandler(u_char* userData, const struct pcap_pkthdr* pkthdr, const u_char* packet);
    void processPacket(const struct pcap_pkthdr* pkthdr, const u_char* packet);
    
    std::string detectApplication(const u_char* payload, uint32_t length, uint8_t protocol);
    bool matchesFilter(const std::string& appName) const;

    std::string interfaceName;
    std::vector<std::string> targetProtocols;
    
    pcap_t* handle = nullptr;
    int linkHeaderLen = 14; 
    
    mutable std::unordered_map<FlowKey, FlowStats, FlowHasher> flowTable;
    mutable std::mutex statsMutex;

    bool running = false;
};
