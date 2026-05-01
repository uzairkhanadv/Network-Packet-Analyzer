#include <iostream>
#include <vector>
#include <fstream>
using namespace std;
struct Packet
{
    string time;
    string sourceip;
    string destip;
    string protocol;
    int packetsize;
    int sourceport;
    int destport;
};
string getservice(int port)
{
    if (port == 80){
        return "HTTP";
    }
    else if (port == 443) {
        return "HTTPS";
    }
    else if (port == 53){
        return "DNS";
    }
    else {
        return "Other";
    }
}
vector<Packet> loaddata(string filename)
{
    vector<Packet> data;
    ifstream file(filename);
    string line;
    getline(file, line);
    while (getline(file, line))
    {
        Packet p;
        string fields[7];
        string temp = "";
        int index = 0;
        for (int i = 0; i < line.length(); i++)
        {
            if (line[i] == ',')
            {
                fields[index++] = temp;
                temp = "";
            }
            else
            {
                temp += line[i];
            }
        }
        fields[index] = temp;
        p.time = fields[0];
        p.sourceip = fields[1];
        p.destip = fields[2];
        p.protocol = fields[3];
        p.packetsize = stoi(fields[4]);
        p.sourceport = stoi(fields[5]);
        p.destport = stoi(fields[6]);
        data.push_back(p);
    }
    return data;
}
void display(vector<Packet> data)
{
    for (int i = 0; i < data.size(); i++)
    {
        cout << data[i].time << " | "
             << data[i].sourceip << " -> " << data[i].destip << " | "
             << data[i].protocol << " | "
             << data[i].packetsize << " bytes | "
             << getservice(data[i].destport) << endl;
    }
}
vector<Packet> filterByProtocol(vector<Packet> data, string proto)
{
    vector<Packet> result;
    for (int i = 0; i < data.size(); i++)
    {
        if (data[i].protocol == proto)
        {
            result.push_back(data[i]);
        }
    }
    return result;
}
void showStats(vector<Packet> data)
{
    int tcp = 0, udp = 0, icmp = 0;
    int totalsize = 0;
    for (int i = 0; i < data.size(); i++)
    {
        if (data[i].protocol == "TCP") tcp++;
        else if (data[i].protocol == "UDP") udp++;
        else if (data[i].protocol == "ICMP") icmp++;
        totalsize += data[i].packetsize;
    }
    int total = data.size();
    cout << "TCP: " << tcp << endl;
    cout << "UDP: " << udp << endl;
    cout << "ICMP: " << icmp << endl;
    if (total != 0)
        cout << "Average Packet Size: " << (totalsize / total) << " bytes\n";
    else
        cout << "Average Packet Size: 0 bytes\n";
}
int main()
{
    vector<Packet> data = loaddata("data.csv");
    int choice;
    cout << "\n1. Start Monitoring\n";
    cout << "2. Show All Data\n";
    cout << "3. Filter by Protocol\n";
    cout << "5. Show Statistics\n";
    cout << "0. Exit\n";
    cout << "Enter choice: ";
    cin >> choice;
    while (choice != 0)
    {
        if (choice == 1)
        {
            cout << "Monitoring Started...\n";
        }
        else if (choice == 2)
        {
            display(data);
        }
        else if (choice == 3)
        {
            string proto;
            cout << "Enter Protocol (TCP/UDP/ICMP): ";
            cin >> proto;

            vector<Packet> filtered = filterByProtocol(data, proto);
            display(filtered);
        }
        else if (choice == 5)
        {
            showStats(data);
        }
        cout << "\n1. Start Monitoring\n";
        cout << "2. Show All Data\n";
        cout << "3. Filter by Protocol\n";
        cout << "5. Show Statistics\n";
        cout << "0. Exit\n";
        cout << "Enter choice: ";
        cin >> choice;
    }
    return 0;
}