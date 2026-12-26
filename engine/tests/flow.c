/* Synthetic game for the isolated Linux ingress test. No knowledge of the
   proxy address, Windows PID framing, node or ACL. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <stdio.h>

int main(int argc, char **argv) {
    WSADATA data;
    if (argc != 2 || WSAStartup(MAKEWORD(2, 2), &data)) return 1;
    unsigned short port = !strcmp(argv[1], "other-port") ? 25566 : 25565;
    struct sockaddr_in source = {.sin_family=AF_INET, .sin_addr.s_addr=inet_addr("192.0.2.3")};
    struct sockaddr_in target = {.sin_family=AF_INET, .sin_addr.s_addr=inet_addr("192.0.2.2"),
                                 .sin_port=htons(port)};
    SOCKET tcp = socket(AF_INET, SOCK_STREAM, 0);
    SOCKET udp = socket(AF_INET, SOCK_DGRAM, 0);
    if (bind(tcp, (SOCKADDR *)&source, sizeof(source)) ||
        connect(tcp, (SOCKADDR *)&target, sizeof(target))) return 2;
    source.sin_addr.s_addr = INADDR_ANY;
    source.sin_port = htons(20000);
    if (bind(udp, (SOCKADDR *)&source, sizeof(source)) ||
        sendto(udp, "\xff\xffu", 3, 0, (SOCKADDR *)&target, sizeof(target)) != 3) return 2;
    /* The receiver must identify the TCP owner before the first write. */
    if (getchar() != 'T' || send(tcp, "tcp", 3, 0) != 3) return 3;
    if (strcmp(argv[1], "matched")) {
        char bytes[8];
        int length = sizeof(source);
        if (recv(tcp, bytes, 3, MSG_WAITALL) != 3 || memcmp(bytes, "tcp", 3)) return 4;
        if (recvfrom(udp, bytes, sizeof(bytes), 0, (SOCKADDR *)&source, &length) != 3) return 6;
        if (source.sin_addr.s_addr != target.sin_addr.s_addr) return 7;
        if (source.sin_port != target.sin_port) return 8;
        if (memcmp(bytes, "\xff\xffu", 3)) return 9;
        if (sendto(udp, "two", 3, 0, (SOCKADDR *)&target, sizeof(target)) != 3) return 10;
    }
    if (getchar() != 'Q') return 5;
    closesocket(tcp);
    closesocket(udp);
    WSACleanup();
    return 0;
}
