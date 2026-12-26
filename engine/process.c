/* local_proxy lifecycle and isolated fixtures.
 * Initialization and framing based on InklingYoshi584's research in PR #1. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <stdint.h>
#include <stdio.h>
#include "compat.h"
#include "process_config.h"

static struct sockaddr_in loopback(unsigned short port) {
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return address;
}

static int wait_read(SOCKET socket, long ms) {
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(socket, &fds);
    struct timeval timeout = {ms / 1000, (ms % 1000) * 1000};
    return select(0, &fds, NULL, NULL, &timeout);
}

static BOOL readable(SOCKET socket) {
    return wait_read(socket, 3000) == 1;
}

static BOOL matches(SOCKET socket, const char *expected, int length) {
    char data[64];
    int offset = 0;
    while (offset < length && readable(socket)) {
        int count = recv(socket, data, length - offset, 0);
        if (count <= 0 || memcmp(data, expected + offset, count)) return FALSE;
        offset += count;
    }
    return offset == length;
}

/* For rule tests, the destination and the mock node are separate listeners.
   A successful direct echo must never count as a packet sent to the node. */
static BOOL exchange(unsigned short port, int type, unsigned short destination, BOOL via_node) {
    const BOOL tcp = type == SOCK_STREAM;
    SOCKET server = socket(AF_INET, type, 0);
    SOCKET client = socket(AF_INET, type, 0);
    SOCKET peer = INVALID_SOCKET;
    SOCKET node = INVALID_SOCKET;
    struct sockaddr_in target = loopback(destination), engine = loopback(port), source;
    if (destination) target.sin_addr.s_addr = inet_addr("192.0.2.2");
    int size = sizeof(target);
    BOOL ok = FALSE;
    if (destination) {
        struct sockaddr_in mock = loopback(42000);
        node = socket(AF_INET, type, 0);
        if (node == INVALID_SOCKET || bind(node, (SOCKADDR *)&mock, sizeof(mock)) ||
            (tcp && listen(node, 1))) goto done;
    }
    if (server == INVALID_SOCKET || client == INVALID_SOCKET ||
        bind(server, (SOCKADDR *)&target, size) ||
        getsockname(server, (SOCKADDR *)&target, &size) ||
        (tcp && listen(server, 1)) ||
        connect(client, (SOCKADDR *)&engine, sizeof(engine))) goto done;

    /* Local request: reserved bytes, this Wine process, network-order endpoint. */
    static const char payload[] = "local-echo";
    enum { HEADER = 22, LENGTH = sizeof(payload) - 1 };
    char request[HEADER + LENGTH] = {0};
    uint64_t pid = GetCurrentProcessId();
    memcpy(request + 8, &pid, sizeof(pid));
    memcpy(request + 16, &target.sin_addr, 4);
    memcpy(request + 20, &target.sin_port, 2);
    memcpy(request + HEADER, payload, LENGTH);
    if (send(client, request, sizeof(request), 0) != sizeof(request)) goto done;
    if (via_node) {
        if (!readable(node)) goto done;
        if (tcp) peer = accept(node, NULL, NULL);
        char data[2048];
        SOCKET input = tcp ? peer : node;
        if (input == INVALID_SOCKET || !readable(input) || recv(input, data, sizeof(data), 0) <= 0)
            goto done;
        ok = wait_read(server, 100) == 0;
        goto done;
    }
    if (!readable(server)) goto done;
    if (tcp) {
        peer = accept(server, NULL, NULL);
        ok = peer != INVALID_SOCKET && matches(peer, payload, LENGTH) &&
             send(peer, payload, LENGTH, 0) == LENGTH && matches(client, payload, LENGTH);
    } else {
        char buffer[64];
        size = sizeof(source);
        if (recvfrom(server, buffer, sizeof(buffer), 0, (SOCKADDR *)&source, &size) != LENGTH ||
            memcmp(buffer, payload, LENGTH) ||
            sendto(server, payload, LENGTH, 0, (SOCKADDR *)&source, size) != LENGTH ||
            !readable(client)) goto done;
        int n = recv(client, buffer, sizeof(buffer), 0);
        ok = n == 10 + LENGTH && !memcmp(buffer + 4, request + 16, 6) &&
             !memcmp(buffer + 10, payload, LENGTH);
    }
    if (ok && node != INVALID_SOCKET) ok = wait_read(node, 100) == 0;
done:
    if (node != INVALID_SOCKET) closesocket(node);
    if (peer != INVALID_SOCKET) closesocket(peer);
    if (client != INVALID_SOCKET) closesocket(client);
    if (server != INVALID_SOCKET) closesocket(server);
    return ok;
}

static BOOL check_transport(unsigned short port, int type, enum process_fixture fixture) {
    if (fixture == ECHO_ONLY) return exchange(port, type, 0, FALSE);
    return exchange(port, type, 25566, FALSE) && exchange(port, type, 25565, fixture == MATCHED);
}

BOOL check_process(FARPROC address, stop_engine stop, enum process_fixture fixture) {
    union { FARPROC proc; start_process typed; } start = { .proc = address };
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data)) return FALSE;

    struct process_config object = {0};
    initialize(&object, 42001);
    set_text(&object, 0, "newbe:127.0.0.1.42000:x:fixture:fixture:1");
    set_text(&object, 0x3c, "");
    if (fixture != ECHO_ONLY) {
        set_text(&object, 0x154, fixture == MATCHED ? "compat.exe" : "other.exe");
        set_text(&object, 0x1cc, "compat.exe,whitelist,0.0.0.0/0:25565");
    }
    uint32_t error[6] = { [5] = 15 };
    int port = start.typed(object.words, error);
    BOOL valid = port > 0 && port < UINT16_MAX;
    BOOL tcp = valid && check_transport(port, SOCK_STREAM, fixture);
    BOOL udp = valid && check_transport(port, SOCK_DGRAM, fixture);
    int stopped = stop();
    WSACleanup();
    printf("start_result=%d\ntcp_echo=%d\nudp_echo=%d\nstop_result=%d\n", port, tcp, udp, stopped);
    return tcp && udp && stopped == 0;
}
