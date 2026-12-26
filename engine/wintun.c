#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

/* This DLL delegates the adapter and packet I/O to a Linux network namespace. */
#define EXPORT __declspec(dllexport)
#define MAX_PACKET 65507

typedef struct {
    SOCKET socket;
    WSAEVENT readable;
} Session;

typedef struct {
    DWORD size;
    BYTE data[];
} Packet;

static volatile LONG capture_failed;
static BOOL notify_host(char event);

/* The session report is replayed over a pipe at shutdown. Bound it by
   event kinds, independently of the number of connections and DNS requests. */
static void report_once(LONG *flag, const char *label) {
    if (InterlockedCompareExchange(flag, 1, 0) == 0) {
        puts(label);
        fflush(stdout);
    }
}

EXPORT void WINAPI UURouteLog(const char *message) {
    const char *event = strstr(message, " [APP] ");
    if (event == NULL) event = strstr(message, " [ERR] ");
    if (event == NULL) return;
    event += sizeof(" [APP] ") - 1;
    if (strncmp(event, "pcap ", sizeof("pcap ") - 1) == 0 &&
        strstr(event, " get dns request: ") != NULL) {
        static LONG reported_match;
        report_once(&reported_match, "dns_rule=matched");
        return;
    }
    if (strncmp(event, "cid ", sizeof("cid ") - 1) == 0 &&
        strstr(event, " resolve domain dst to fake ip ") != NULL &&
        strstr(event, " but no local/remote ip, close") != NULL) {
        static LONG reported_missing;
        report_once(&reported_missing, "dns_resolution=destination_missing");
        return;
    }
    if (strncmp(event, "ignore tcp packet to ", sizeof("ignore tcp packet to ") - 1) == 0 &&
        strstr(event, " have no remote ips yet") != NULL) {
        static LONG reported_remote_dns;
        report_once(&reported_remote_dns, "dns_resolution=remote_pending");
        return;
    }
    if (strncmp(event, "udp channel closed: addr = ", sizeof("udp channel closed: addr = ") - 1) == 0 &&
        strstr(event, ":53, sock = ") != NULL) {
        const char *stats = strstr(event, "server side rx ");
        if (stats != NULL) {
            stats += sizeof("server side rx ") - 1;
            char *end;
            unsigned long received = strtoul(stats, &end, 10);
            if (end != stats && received > 0) {
                static LONG reported_received;
                report_once(&reported_received, "dns_transport=received");
            }
        }
        return;
    }
    static const struct {
        const char *prefix;
        const char *label;
    } labels[] = {
        { "newing tcp channel (via direct,", "tcp_route=direct" },
        { "newing tcp channel (via proxy,", "tcp_route=proxy" },
        { "newing tcp channel (via tproxy,", "tcp_route=tproxy" },
        { "new tcp channel (via direct)", "tcp_route=direct" },
        { "new tcp channel (via proxy)", "tcp_route=proxy" },
        { "new tcp channel (via tproxy)", "tcp_route=tproxy" },
        { "netask tcp bridge connected", "netask=connected" },
        { "handshake success, peer = ", "relay_login=accepted" },
        { "TcpChannel::on_handshake: login failed", "relay_login=rejected" },
        { "TcpChannel::on_handshake: protobuf ", "relay_handshake=invalid" },
        { "on_server_connect: handshake failed", "relay_handshake=connect_error" },
        { "on_server_read: handshake failed", "relay_handshake=read_error" },
        { "TcpChannel::connect: init to ", "relay_transport=init_error" },
        { "TcpChannel no_http_header_redirect: ", "relay_transport=sni" },
        { "DNS Packet capture init failed", "dns_capture=failed" },
        { "dns capture uucap ", "dns_capture=ready" },
        { "load_dns_map str: ", "dns_rule=invalid" },
        { "getaddrinfo get dns response: ", "dns_resolution=local" },
        { "get remote dns response: ", "dns_resolution=remote" },
    };
    static LONG reported[ARRAYSIZE(labels)];
    for (unsigned i = 0; i < ARRAYSIZE(labels); ++i) {
        if (strncmp(event, labels[i].prefix, strlen(labels[i].prefix)) == 0) {
            if (strcmp(labels[i].label, "dns_capture=failed") == 0 &&
                !InterlockedExchange(&capture_failed, 1))
                notify_host('X');
            report_once(&reported[i], labels[i].label);
            return;
        }
    }
}

static unsigned long env_number(const char *name, unsigned long maximum) {
    const char *value = getenv(name);
    char *end;
    if (value == NULL || *value < '0' || *value > '9') return 0;
    unsigned long number = strtoul(value, &end, 10);
    return *end == '\0' && number <= maximum ? number : 0;
}

static SOCKET connect_host(void) {
    unsigned long port = env_number("UU_TUN_PORT", 65535);
    WSADATA data;
    if (port == 0 || WSAStartup(MAKEWORD(2, 2), &data) != 0) {
        SetLastError(ERROR_NOT_READY);
        return INVALID_SOCKET;
    }
    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in host = { .sin_family = AF_INET, .sin_port = htons((u_short)port) };
    host.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (sock != INVALID_SOCKET && connect(sock, (struct sockaddr *)&host, sizeof(host)) == 0)
        return sock;
    if (sock != INVALID_SOCKET) closesocket(sock);
    WSACleanup();
    SetLastError(ERROR_NOT_READY);
    return INVALID_SOCKET;
}

static BOOL notify_host(char event) {
    SOCKET host = connect_host();
    if (host == INVALID_SOCKET) return FALSE;
    BOOL sent = send(host, &event, 1, 0) == 1;
    closesocket(host);
    WSACleanup();
    return sent;
}

EXPORT BOOL WINAPI UURouteReady(void) {
    return notify_host(InterlockedCompareExchange(&capture_failed, 0, 0) ? 'X' : 'R');
}

EXPORT int __cdecl UUSendCapturePacket(void *capture, const BYTE *frame, int length) {
    static const BYTE dns_endpoints[] = {192, 0, 2, 53, 172, 19, 84, 237};
    const unsigned ethernet = 14;
    if (length >= 42 && length <= 1500 && frame[12] == 8 && frame[13] == 0 &&
        frame[14] == 0x45 && frame[23] == IPPROTO_UDP &&
        memcmp(frame + ethernet + 12, dns_endpoints, sizeof(dns_endpoints)) == 0 &&
        frame[34] == 0 && frame[35] == 53) {
        BYTE packet[1500];
        packet[0] = 'F';
        memcpy(packet + 1, frame + ethernet, length - ethernet);
        SOCKET host = connect_host();
        if (host == INVALID_SOCKET) return -1;
        int sent = send(host, (const char *)packet, length - ethernet + 1, 0);
        closesocket(host);
        WSACleanup();
        return sent == length - (int)ethernet + 1 ? 0 : -1;
    }
    typedef int (__cdecl *send_capture)(void *, const BYTE *, int);
    union { FARPROC proc; send_capture typed; } sender = {
        .proc = GetProcAddress(GetModuleHandleW(L"wpcap.dll"), "pcap_sendpacket"),
    };
    return sender.proc == NULL ? -1 : sender.typed(capture, frame, length);
}

EXPORT void *WINAPI WintunOpenAdapter(LPCWSTR name) {
    (void)name;
    NET_IFINDEX index = env_number("UU_TUN_IFINDEX", 0xffffffff);
    NET_LUID *adapter = malloc(sizeof(*adapter));
    if (adapter == NULL) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    DWORD error = index == 0 ? ERROR_NOT_READY : ConvertInterfaceIndexToLuid(index, adapter);
    if (error != NO_ERROR) {
        free(adapter);
        SetLastError(error);
        return NULL;
    }
    return adapter;
}

EXPORT void *WINAPI WintunCreateAdapter(LPCWSTR name, LPCWSTR type, const GUID *guid) {
    (void)type;
    (void)guid;
    return WintunOpenAdapter(name);
}

EXPORT void WINAPI WintunCloseAdapter(void *adapter) { free(adapter); }

EXPORT void WINAPI WintunGetAdapterLUID(void *adapter, NET_LUID *luid) {
    *luid = *(NET_LUID *)adapter;
}

EXPORT DWORD WINAPI WintunGetRunningDriverVersion(void) { return 14; }

/* The adapter does not install a Windows driver. */
EXPORT BOOL WINAPI WintunDeleteDriver(void) { return TRUE; }

typedef void (CALLBACK *wintun_logger)(int, DWORD64, LPCWSTR);
EXPORT void WINAPI WintunSetLogger(wintun_logger logger) { (void)logger; }

EXPORT void WINAPI WintunEndSession(Session *session) {
    closesocket(session->socket);
    WSACloseEvent(session->readable);
    WSACleanup();
    free(session);
}

EXPORT Session *WINAPI WintunStartSession(void *adapter, DWORD capacity) {
    (void)adapter;
    (void)capacity;
    Session *session = malloc(sizeof(*session));
    if (session == NULL) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    session->socket = connect_host();
    if (session->socket == INVALID_SOCKET) {
        free(session);
        return NULL;
    }
    session->readable = WSACreateEvent();
    if (session->readable == WSA_INVALID_EVENT ||
        WSAEventSelect(session->socket, session->readable, FD_READ) != 0 ||
        send(session->socket, "S", 1, 0) != 1) {
        WintunEndSession(session);
        SetLastError(ERROR_NOT_READY);
        return NULL;
    }
    return session;
}

EXPORT HANDLE WINAPI WintunGetReadWaitEvent(Session *session) { return session->readable; }

EXPORT BYTE *WINAPI WintunReceivePacket(Session *session, DWORD *size) {
    WSANETWORKEVENTS events;
    if (WSAEnumNetworkEvents(session->socket, session->readable, &events) != 0) return NULL;
    BYTE *packet = malloc(MAX_PACKET);
    if (packet == NULL) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    int received = recv(session->socket, (char *)packet, MAX_PACKET, 0);
    if (received <= 0) {
        DWORD error = WSAGetLastError();
        free(packet);
        SetLastError(received == 0 || error == WSAEWOULDBLOCK ? ERROR_NO_MORE_ITEMS : error);
        return NULL;
    }
    unsigned header = (unsigned)(packet[0] & 0x0f) * 4;
    static LONG reported_syn;
    if (header >= 20 && received >= (int)header + 20 && packet[0] >> 4 == 4 &&
        packet[9] == IPPROTO_TCP && (packet[header + 13] & 0x12) == 0x02 &&
        InterlockedCompareExchange(&reported_syn, 1, 0) == 0) {
        puts("tun_adapter=received_syn");
        fflush(stdout);
    }
    *size = (DWORD)received;
    return packet;
}

EXPORT void WINAPI WintunReleaseReceivePacket(Session *session, BYTE *packet) {
    (void)session;
    free(packet);
}

EXPORT BYTE *WINAPI WintunAllocateSendPacket(Session *session, DWORD size) {
    (void)session;
    if (size == 0 || size > MAX_PACKET) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    Packet *packet = malloc(sizeof(*packet) + size);
    if (packet == NULL) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    packet->size = size;
    return packet->data;
}

EXPORT void WINAPI WintunSendPacket(Session *session, BYTE *data) {
    Packet *packet = (Packet *)(data - offsetof(Packet, data));
    send(session->socket, (char *)data, (int)packet->size, 0);
    free(packet);
}

EXPORT void WINAPI UUInitializeUnicastIpAddressEntry(MIB_UNICASTIPADDRESS_ROW *row) {
    memset(row, 0, sizeof(*row));
    row->PrefixOrigin = IpPrefixOriginUnchanged;
    row->SuffixOrigin = IpSuffixOriginUnchanged;
    row->ValidLifetime = row->PreferredLifetime = 0xffffffff;
    row->OnLinkPrefixLength = 255;
}

static DWORD address_operation(const MIB_UNICASTIPADDRESS_ROW *row, BYTE operation) {
    NET_LUID expected;
    NET_IFINDEX index = env_number("UU_TUN_IFINDEX", 0xffffffff);
    if (row->Address.si_family != AF_INET || row->OnLinkPrefixLength > 32 ||
        index == 0 || ConvertInterfaceIndexToLuid(index, &expected) != NO_ERROR ||
        row->InterfaceLuid.Value != expected.Value) return ERROR_NOT_SUPPORTED;
    SOCKET sock = connect_host();
    if (sock == INVALID_SOCKET) return ERROR_NOT_READY;
    BYTE data[6] = { operation };
    memcpy(data + 1, &row->Address.Ipv4.sin_addr, 4);
    data[5] = row->OnLinkPrefixLength;
    DWORD deadline = 2500;
    BYTE response = 0;
    BOOL ok = setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (char *)&deadline, sizeof(deadline)) == 0 &&
        send(sock, (char *)data, sizeof(data), 0) == sizeof(data) &&
        recv(sock, (char *)&response, 1, 0) == 1 && response == 1;
    closesocket(sock);
    WSACleanup();
    return ok ? NO_ERROR : ERROR_NOT_READY;
}

EXPORT DWORD WINAPI UUCreateUnicastIpAddressEntry(const MIB_UNICASTIPADDRESS_ROW *row) {
    return address_operation(row, 'A');
}

EXPORT DWORD WINAPI UUDeleteUnicastIpAddressEntry(const MIB_UNICASTIPADDRESS_ROW *row) {
    return address_operation(row, 'D');
}
