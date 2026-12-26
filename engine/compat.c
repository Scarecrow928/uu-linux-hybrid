#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include "compat.h"

typedef void *(__cdecl *open_capture)(const char *, int, int, int, void *, char *);
typedef int (__cdecl *next_capture)(void *, const uint32_t **, const uint8_t **);
typedef void (__cdecl *close_capture)(void *);

static BOOL verify_capture(void) {
    HMODULE capture = GetModuleHandleW(L"uu_fp.dll");
    if (capture == NULL) {
        return FALSE;
    }
    union { FARPROC proc; open_capture typed; } open = {
        .proc = GetProcAddress(capture, "uufp_open"),
    };
    union { FARPROC proc; next_capture typed; } next = {
        .proc = GetProcAddress(capture, "uufp_n_e"),
    };
    union { FARPROC proc; close_capture typed; } close = {
        .proc = GetProcAddress(capture, "uufp_close"),
    };
    if (open.proc == NULL || next.proc == NULL || close.proc == NULL) {
        return FALSE;
    }

    /* PCAP v2.4, Ethernet link type, one 60-byte synthetic frame. */
    static const uint8_t header[] = {
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
        1, 0, 0, 0, 0, 0, 0, 0, 60, 0, 0, 0, 60, 0, 0, 0,
    };
    static const uint8_t frame[60] = {
        2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x88, 0xb5, 0x55, 0x55,
    };
    FILE *file = fopen("fixture.pcap", "wb");
    if (file == NULL) {
        return FALSE;
    }
    BOOL wrote = fwrite(header, 1, sizeof(header), file) == sizeof(header) &&
        fwrite(frame, 1, sizeof(frame), file) == sizeof(frame);
    if (fclose(file) != 0 || !wrote) {
        return FALSE;
    }

    char error[1024] = {0};
    void *handle = open.typed("file://fixture.pcap", 65535, 0, 100, NULL, error);
    if (handle == NULL) {
        return FALSE;
    }
    const uint32_t *packet = NULL;
    const uint8_t *payload = NULL;
    BOOL read = next.typed(handle, &packet, &payload) == 1 &&
        packet != NULL && payload != NULL && packet[2] == sizeof(frame) &&
        packet[3] == sizeof(frame) && memcmp(payload, frame, sizeof(frame)) == 0;
    BOOL eof = read && next.typed(handle, &packet, &payload) == -2;
    close.typed(handle);
    return eof;
}

int wmain(int argc, wchar_t **argv) {
    BOOL local = argc >= 2 && wcscmp(argv[1], L"local_proxy") == 0;
    BOOL test_start = argc == 3 && wcscmp(argv[2], L"start_fixture") == 0;
    enum process_fixture fixture = ECHO_ONLY;
    if (local && argc == 3) {
        if (wcscmp(argv[2], L"rules_fixture") == 0) fixture = MATCHED;
        if (wcscmp(argv[2], L"unmatched_fixture") == 0) fixture = UNMATCHED;
        test_start |= fixture != ECHO_ONLY;
    }
    BOOL test_bridge = argc == 3 && !local && wcscmp(argv[2], L"bridge_fixture") == 0;
    BOOL live_bridge = argc == 3 && !local && wcscmp(argv[2], L"bridge_live") == 0;
    if (argc < 2 || argc > 3 || (!local && wcscmp(argv[1], L"tun2proxy") != 0) ||
        (argc >= 3 && !test_start && !test_bridge && !live_bridge)) {
        return 2;
    }

    wchar_t path[MAX_PATH];
    DWORD length = GetModuleFileNameW(NULL, path, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        return 2;
    }

    wchar_t *filename = wcsrchr(path, L'\\');
    const wchar_t *library = local ? L"local_proxy.dll" : L"tun2proxy.dll";
    size_t library_length = wcslen(library) + 1;
    if (filename == NULL || (size_t)(filename + 1 - path) + library_length > MAX_PATH) {
        return 2;
    }
    memcpy(filename + 1, library, library_length * sizeof(*library));

    HMODULE engine = LoadLibraryExW(path, NULL,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (engine == NULL) {
        printf("load_error=%lu\n", GetLastError());
        return 3;
    }

    FARPROC start = GetProcAddress(engine, local ? "start_local_proxy" : "start_tun2proxy");
    BOOL has_start = start != NULL;
    union { FARPROC proc; stop_engine typed; } stop = {
        .proc = GetProcAddress(engine, local ? "stop_local_proxy" : "stop_tun2proxy"),
    };
    BOOL has_stop = stop.proc != NULL;
    printf("loaded=1\nstart_export=%d\nstop_export=%d\n", has_start, has_stop);
    BOOL cold_stop = has_stop && stop.typed() == -1;
    BOOL capture = verify_capture();
    printf("cold_stop=%d\npcap_read=%d\n", cold_stop, capture);
    HMODULE adapter = NULL;
    const wchar_t *bridge_path = NULL;
    if (test_bridge || live_bridge) {
        const wchar_t bridge_file[] = L"uu-linux-hybrid-wintun.dll";
        if ((size_t)(filename + 1 - path) + ARRAYSIZE(bridge_file) > MAX_PATH) return 2;
        memcpy(filename + 1, bridge_file, sizeof(bridge_file));
        adapter = prepare_bridge(engine, path, live_bridge);
        if (adapter == NULL || (live_bridge && !prepare_dns_capture(engine, adapter))) {
            printf("adapter_setup_failed=%lu\n", GetLastError());
            return 4;
        }
        bridge_path = path;
    }
    BOOL ready = has_start && has_stop && cold_stop && capture;
    if (ready && (test_start || test_bridge || live_bridge)) {
        ready = local ? check_process(start, stop.typed, fixture)
                      : run_route(engine, start, stop.typed, bridge_path, adapter, live_bridge);
    }
    FreeLibrary(engine);
    if (adapter != NULL) FreeLibrary(adapter);
    return ready ? 0 : 4;
}
