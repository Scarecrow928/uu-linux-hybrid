/* Test-only, built in an isolated scratch directory by transparent_process_ingress. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <fcntl.h>
#include <io.h>
#include <iphlpapi.h>
#include <stdio.h>
#include "../compat.h"
#include "../process_config.h"

/* Only winsock endpoints in this Wine server can supply a Windows PID.
   A UDP wildcard bind is valid, but a reused port is ambiguous. */
static DWORD socket_owner(BOOL tcp, const struct sockaddr_in *local, const struct sockaddr_in *remote) {
    DWORD size = 0, owner = 0;
    if (tcp) GetExtendedTcpTable(NULL, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    else GetExtendedUdpTable(NULL, &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    if (!size || size > 16 * 1024 * 1024) return 0;
    void *table = malloc(size);
    if (!table) return 0;
    unsigned matches = 0;
    if (tcp && !GetExtendedTcpTable(table, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)) {
        MIB_TCPTABLE_OWNER_PID *rows = table;
        for (DWORD i = 0; i < rows->dwNumEntries; ++i) {
            const MIB_TCPROW_OWNER_PID *row = &rows->table[i];
            if (row->dwState != MIB_TCP_STATE_ESTAB ||
                row->dwLocalAddr != local->sin_addr.s_addr || row->dwLocalPort != local->sin_port ||
                row->dwRemoteAddr != remote->sin_addr.s_addr || row->dwRemotePort != remote->sin_port)
                continue;
            owner = row->dwOwningPid;
            ++matches;
        }
    } else if (!tcp && !GetExtendedUdpTable(table, &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0)) {
        MIB_UDPTABLE_OWNER_PID *rows = table;
        for (DWORD i = 0; i < rows->dwNumEntries; ++i) {
            const MIB_UDPROW_OWNER_PID *row = &rows->table[i];
            if ((row->dwLocalAddr && row->dwLocalAddr != local->sin_addr.s_addr) ||
                row->dwLocalPort != local->sin_port) continue;
            owner = row->dwOwningPid;
            ++matches;
        }
    }
    free(table);
    if (matches != 1 || !owner || owner == GetCurrentProcessId()) return 0;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, owner);
    if (!process) return 0;
    wchar_t path[MAX_PATH];
    DWORD length = ARRAYSIZE(path);
    BOOL known = QueryFullProcessImageNameW(process, 0, path, &length);
    CloseHandle(process);
    return known && length ? owner : 0;
}

static BOOL serve_owners(void) {
    int op;
    while ((op = fgetc(stdin)) != EOF) {
        if (op == 'Q') return TRUE;
        if (op != 'T' && op != 'U') return FALSE;
        struct sockaddr_in endpoints[2] = {0};
        for (unsigned i = 0; i < 2; ++i) {
            if (fread(&endpoints[i].sin_addr, 1, 4, stdin) != 4 ||
                fread(&endpoints[i].sin_port, 1, 2, stdin) != 2) return FALSE;
        }
        DWORD owner = socket_owner(op == 'T', endpoints, endpoints + 1);
        printf("owner=%lu\n", owner);
        if (fflush(stdout)) return FALSE;
    }
    return FALSE;
}

/* Matches ProcessGrant::write_config. No caller-supplied PID or executable path. */
static BOOL run_process(FARPROC address, stop_engine stop) {
    union { FARPROC proc; start_process typed; } start = { .proc = address };
    uint16_t netask;
    if (_setmode(_fileno(stdin), _O_BINARY) < 0 ||
        fread(&netask, sizeof(netask), 1, stdin) != 1 || !netask) return FALSE;
    struct process_config object = {0};
    wchar_t game[25] = {0};
    initialize(&object, netask);
    enum { INFO, KEY, GAME, NAMES, FUZZY, PUBLISHER, FUZZY_PUBLISHER, WHITELIST, ACL, COUNT };
    static const unsigned offsets[COUNT] = {0, 0x3c, 0x254, 0x154, 0x16c, 0x184, 0x19c, 0x1b4, 0x1cc};
    char *fields[COUNT] = {0};
    uint16_t lengths[COUNT] = {0};
    BOOL ok = FALSE;
    for (unsigned i = 0; i < COUNT; ++i) {
        if (fread(lengths + i, sizeof(uint16_t), 1, stdin) != 1) goto done;
        unsigned n = lengths[i];
        if (n > 32768 || (!n && (i <= NAMES || i == ACL))) goto done;
        fields[i] = calloc(n + 1, 1);
        if (!fields[i] || fread(fields[i], 1, n, stdin) != n || memchr(fields[i], 0, n)) goto done;
        if (i == GAME) {
            if (n != 24 || strspn(fields[i], "0123456789abcdefABCDEF") != n) goto done;
            for (unsigned j = 0; j < n; ++j) game[j] = fields[i][j];
            object.words[0x254 / 4] = (uintptr_t)game;
            object.words[0x264 / 4] = object.words[0x268 / 4] = n;
        } else {
            set_text(&object, offsets[i], fields[i]);
        }
    }
    object.words[0x38 / 4] = 1;
    ((unsigned char *)object.words)[0x58] = 1;
    ((unsigned char *)object.words)[0x20e] = 1;
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data)) goto done;
    uint32_t error[6] = { [5] = 15 };
    int port = start.typed(object.words, error);
    printf("process_port=%d\n", port);
    ok = !fflush(stdout) && port > 0 && port < UINT16_MAX && serve_owners();
    int stopped = port > 0 ? stop() : -1;
    printf("stop_result=%d\n", stopped);
    ok = ok && stopped == 0;
    WSACleanup();
done:
    SecureZeroMemory(&object, sizeof(object));
    for (unsigned i = 0; i < COUNT; ++i) {
        if (fields[i]) {
            SecureZeroMemory(fields[i], lengths[i]);
            free(fields[i]);
        }
    }
    return ok;
}

int main(void) {
    wchar_t path[MAX_PATH];
    DWORD n = GetFullPathNameW(L"local_proxy.dll", ARRAYSIZE(path), path, NULL);
    if (!n || n >= ARRAYSIZE(path)) return 2;
    HMODULE engine = LoadLibraryExW(path, NULL,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!engine) return 3;
    FARPROC start = GetProcAddress(engine, "start_local_proxy");
    union { FARPROC proc; stop_engine typed; } stop = {
        .proc = GetProcAddress(engine, "stop_local_proxy"),
    };
    BOOL ok = start && stop.proc && run_process(start, stop.typed);
    FreeLibrary(engine);
    return ok ? 0 : 4;
}
