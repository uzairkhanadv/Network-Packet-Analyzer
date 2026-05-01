#define WPCAP
#define HAVE_REMOTE
#include <iostream>
#include <vector>
#include <string>
#include <fstream>
#include <pcap.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <ctime>
#pragma comment(lib, "wpcap.lib")
#pragma comment(lib, "ws2_32.lib")
using namespace std;
struct EthHeader {
    u_char dest[6];
    u_char src[6];
    u_short type;
};
struct IpHeader {
    unsigned char iph_ihl : 4, iph_ver : 4;
    unsigned char iph_tos;
    unsigned short iph_len;
    unsigned short iph_ident;
    unsigned short iph_flag : 3, iph_offset : 13;
    unsigned char iph_ttl;
    unsigned char iph_protocol;
    unsigned short iph_chksum;
    struct in_addr iph_sourceip;
    struct in_addr iph_destip;
};
struct TcpHeader {
    unsigned short src_port;
    unsigned short dest_port;
    unsigned int seq;
    unsigned int ack;
    unsigned char offset;
    unsigned char flags;
    unsigned short window;
    unsigned short checksum;
    unsigned short urgent;
};
struct UdpHeader {
    unsigned short src_port;
    unsigned short dest_port;
    unsigned short length;
    unsigned short checksum;
};
struct Packet {
    string time;
    string sourceip;
    string destip;
    string protocol;
    int packetsize;
    int sourceport;
    int destport;
};
vector<Packet> liveData;
void saveToCSV(const string &filename, const vector<Packet> &data) {
    ofstream file(filename);
    if (!file.is_open()) {
        cout << "CSV file open nahi hui!" << endl;
        return;
    }
    file << "time,sourceip,destip,protocol,packetsize,sourceport,destport\n";
    for (const auto &p : data) {
        file << p.time << ","
             << p.sourceip << ","
             << p.destip << ","
             << p.protocol << ","
             << p.packetsize << ","
             << p.sourceport << ","
             << p.destport << "\n";
    }
    file.close();
    cout << "Data saved to " << filename << " (" << data.size() << " packets)" << endl;
}
string getTime() {
    time_t now = time(0);
    string t = ctime(&now);
    if (!t.empty() && t.back() == '\n') t.pop_back();
    return t;
}
string getService(int port) {
    if (port == 80)  return "HTTP";
    if (port == 443) return "HTTPS";
    if (port == 53)  return "DNS";
    if (port == 22)  return "SSH";
    if (port == 21)  return "FTP";
    if (port == 25)  return "SMTP";
    return "Unknown";
}
void packetHandler(u_char *userData,
                   const struct pcap_pkthdr *pkthdr,
                   const u_char *packet)
{
    const EthHeader *eth = (EthHeader *)packet;
    if (ntohs(eth->type) != 0x0800) return;
    const IpHeader *ip = (IpHeader *)(packet + sizeof(EthHeader));
    Packet p;
    p.time = getTime();
    p.packetsize = pkthdr->len;
    p.sourceip = inet_ntoa(ip->iph_sourceip);
    p.destip = inet_ntoa(ip->iph_destip);
    p.sourceport = 0;
    p.destport = 0;
    if (ip->iph_protocol == 6) {
        p.protocol = "TCP";
        int ip_header_len = (ip->iph_ihl) * 4;
        const TcpHeader *tcp = (TcpHeader *)(packet + sizeof(EthHeader) + ip_header_len);
        p.sourceport = ntohs(tcp->src_port);
        p.destport = ntohs(tcp->dest_port);
    } else if (ip->iph_protocol == 17) {
        p.protocol = "UDP";
        int ip_header_len = (ip->iph_ihl) * 4;
        const UdpHeader *udp = (UdpHeader *)(packet + sizeof(EthHeader) + ip_header_len);
        p.sourceport = ntohs(udp->src_port);
        p.destport = ntohs(udp->dest_port);
    } else if (ip->iph_protocol == 1) {
        p.protocol = "ICMP";
    } else {
        p.protocol = "Other";
    }
    liveData.push_back(p);
    cout << "[" << p.time << "] "
         << p.sourceip << ":" << p.sourceport
         << " -> "
         << p.destip << ":" << p.destport
         << " | " << p.protocol
         << " | " << p.packetsize << " bytes"
         << " | " << getService(p.destport)
         << endl;
    saveToCSV("data.csv", liveData);
}
void startSniffing() {
    pcap_if_t *alldevs;
    pcap_if_t *device;
    char errbuf[PCAP_ERRBUF_SIZE];

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        cout << "Device error: " << errbuf << endl;
        return;
    }
    if (alldevs == NULL) {
        cout << "Koi device nahi mila! Administrator mode mein run karo." << endl;
        return;
    }
    cout << "\nAvailable Devices:\n";
    int i = 1;
    for (pcap_if_t *d = alldevs; d != NULL; d = d->next) {
        cout << i++ << ". " << d->name;
        if (d->description) cout << " (" << d->description << ")";
        cout << endl;
    }
    int devChoice;
    cout << "Device number choose karo: ";
    cin >> devChoice;
    device = alldevs;
    for (int j = 1; j < devChoice && device != NULL; j++)
        device = device->next;
    if (device == NULL) {
        cout << "Galat choice!" << endl;
        pcap_freealldevs(alldevs);
        return;
    }
    cout << "Using: " << device->name << endl;
    pcap_t *handle = pcap_open_live(device->name, 65536, 1, 1000, errbuf);
    if (handle == NULL) {
        cout << "Open error: " << errbuf << endl;
        pcap_freealldevs(alldevs);
        return;
    }
    cout << "Sniffing started... (50 packets capture hoge)\n";
    cout << "----------------------------------------\n";
    pcap_loop(handle, 50, packetHandler, NULL);
    saveToCSV("data.csv", liveData);
    cout << "Sniffing complete! data.csv update ho gaya.\n";
    pcap_close(handle);
    pcap_freealldevs(alldevs);
}
void display(vector<Packet> &data) {
    if (data.empty()) {
        cout << "There is no data! Do sniffing first." << endl;
        return;
    }
    cout << "\n--- PACKET DATA ---\n";
    for (int i = 0; i < data.size(); i++) {
        cout << data[i].time << " | "
             << data[i].sourceip << ":" << data[i].sourceport
             << " -> "
             << data[i].destip << ":" << data[i].destport
             << " | " << data[i].protocol
             << " | " << data[i].packetsize << " bytes"
             << " | " << getService(data[i].destport)
             << endl;
    }
}
vector<Packet> filterByProtocol(vector<Packet> &data, string proto) {
    vector<Packet> result;
    for (int i = 0; i < data.size(); i++) {
        if (data[i].protocol == proto) result.push_back(data[i]);
    }
    return result;
}
void showStats(vector<Packet> &data) {
    if (data.empty()) {
        cout << "There is no data!" << endl;
        return;
    }
    int tcp = 0, udp = 0, icmp = 0, other = 0, totalSize = 0;
    for (int i = 0; i < data.size(); i++) {
        if (data[i].protocol == "TCP") tcp++;
        else if (data[i].protocol == "UDP") udp++;
        else if (data[i].protocol == "ICMP") icmp++;
        else other++;
        totalSize += data[i].packetsize;
    }
    cout << "\n--- STATISTICS ---\n";
    cout << "Total Packets: " << data.size() << endl;
    cout << "TCP: " << tcp << endl;
    cout << "UDP: " << udp << endl;
    cout << "ICMP: " << icmp << endl;
    cout << "Other: " << other << endl;
    cout << "Total Size: " << totalSize << " bytes" << endl;
    cout << "Average Size: " << totalSize / (int)data.size() << " bytes" << endl;
}
int main() {
    int choice;
    while (true) {
        cout << "\n1. Start Monitoring\n";
        cout << "2. Show Data\n";
        cout << "3. Filter by Protocol\n";
        cout << "4. Show Stats\n";
        cout << "5. Clear Data\n";
        cout << "0. Exit\n";
        cout << "Enter choice: ";
        cin >> choice;
        if (choice == 1) {
            startSniffing();
        } else if (choice == 2) {
            display(liveData);
        } else if (choice == 3) {
            string proto;
            cout << "Protocol enter karo (TCP/UDP/ICMP): ";
            cin >> proto;
            vector<Packet> filtered = filterByProtocol(liveData, proto);
            display(filtered);
        } else if (choice == 4) {
            showStats(liveData);
        } else if (choice == 5) {
            liveData.clear();
            cout << "Data clear!" << endl;
        } else if (choice == 0) {
            break;
        }
    }
    return 0;
}