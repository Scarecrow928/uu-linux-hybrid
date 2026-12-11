#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <io.h>

typedef int (__cdecl *stop_engine)(void);
typedef int (__cdecl *start_process)(const void *, void *);
typedef int (__cdecl *start_route)(const void *);
typedef void *(__thiscall *construct_config)(void *);
typedef void (__thiscall *destroy_config)(void *);
typedef void *(__thiscall *assign_string)(void *, const char *);
typedef void *(__thiscall *append_wide)(void *, const wchar_t *, size_t);
typedef void *(__cdecl *open_capture)(const char *, int, int, int, void *, char *);
typedef int (__cdecl *next_capture)(void *, const uint32_t **, const uint8_t **);
typedef void (__cdecl *close_capture)(void *);

static void __cdecl discard_fixture_statistics(const void *session, const void *sent,
    const void *received) {
    (void)session;
    (void)sent;
    (void)received;
}

static BOOL replace_import(HMODULE engine, HMODULE adapter, DWORD rva, const char *replacement) {
    FARPROC *entry = (FARPROC *)((uintptr_t)engine + rva);
    FARPROC proc = GetProcAddress(adapter, replacement);
    DWORD protection;
    if (*entry == NULL || proc == NULL ||
        !VirtualProtect(entry, sizeof(*entry), PAGE_READWRITE, &protection))
        return FALSE;
    *entry = proc;
    return VirtualProtect(entry, sizeof(*entry), protection, &protection);
}

static HMODULE prepare_bridge(HMODULE engine, const wchar_t *path, BOOL live) {
    HMODULE adapter = LoadLibraryExW(path, NULL,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (adapter == NULL) return NULL;
    if (!replace_import(engine, adapter, 0x2880b4, "UUInitializeUnicastIpAddressEntry") ||
        !replace_import(engine, adapter, 0x2880c4, "UUDeleteUnicastIpAddressEntry") ||
        !replace_import(engine, adapter, 0x2880d0, "UUCreateUnicastIpAddressEntry") ||
        (live && !replace_import(engine, adapter, 0x2880f0, "UURouteLog"))) return NULL;
    return adapter;
}

static BOOL prepare_dns_capture(HMODULE engine, HMODULE adapter) {
    HMODULE capture = LoadLibraryExW(L"wpcap.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (capture == NULL) return FALSE;
    const struct {
        DWORD rva;
        const char *name;
    } imports[] = {
        { 0x2887d4, "pcap_compile" },
        { 0x2887d8, "pcap_freealldevs" },
        { 0x2887e4, "pcap_setnonblock" },
        { 0x2887e8, "pcap_getevent" },
        { 0x2887ec, "pcap_findalldevs_ex" },
        { 0x2887f0, "pcap_close" },
        { 0x2887f8, "pcap_open" },
        { 0x28880c, "pcap_next_ex" },
        { 0x288810, "pcap_setfilter" },
    };
    for (unsigned i = 0; i < ARRAYSIZE(imports); ++i) {
        if (!replace_import(engine, capture, imports[i].rva, imports[i].name)) return FALSE;
    }
    return replace_import(engine, adapter, 0x288800, "UUSendCapturePacket");
}

static BOOL read_start_grant(uint32_t *config, assign_string assign) {
    uint16_t ports[2];
    _setmode(_fileno(stdin), _O_BINARY);
    if (fread(ports, sizeof(ports[0]), ARRAYSIZE(ports), stdin) != ARRAYSIZE(ports) ||
        ports[0] == 0 || ports[1] == 0) return FALSE;
    config[0x34 / 4] = ports[0];
    config[0x168 / 4] = ports[1];
    if (fread(&config[0x15c / 4], sizeof(uint32_t), 3, stdin) != 3) return FALSE;
    int dns_mask = fgetc(stdin);
    if (dns_mask != UINT8_MAX) {
        if (dns_mask < 0 || dns_mask > 0x0f) return FALSE;
        for (unsigned bit = 0; bit < 4; ++bit)
            ((BYTE *)config)[0x330 + bit] = (dns_mask >> bit) & 1;
    }
    uint32_t session_id;
    BYTE session_options[6];
    if (fread(&session_id, sizeof(session_id), 1, stdin) != 1 ||
        fread(session_options, 1, sizeof(session_options), stdin) != sizeof(session_options)) return FALSE;
    for (size_t i = 0; i < ARRAYSIZE(session_options); ++i) {
        if ((i != 1 && session_options[i] > 1) ||
            (session_id == 0 && session_options[i] != 0)) return FALSE;
    }
    config[0x70 / 4] = session_id;
    config[0x74 / 4] = session_options[0];
    config[0x2ec / 4] = session_options[1];
    ((BYTE *)config)[0x2cf] = session_options[2];
    memcpy((BYTE *)config + 0x418, session_options + 3, 3); /* 5256 at 0x8916e7–0x891775. */
    const unsigned offsets[] = { 0x04, 0x338, 0x350, 0x368 };
    char text[2049];
    for (unsigned i = 0; i < ARRAYSIZE(offsets); ++i) {
        uint16_t size;
        if (fread(&size, sizeof(size), 1, stdin) != 1 || size == 0 || size >= sizeof(text) ||
            fread(text, 1, size, stdin) != size || memchr(text, 0, size) != NULL) {
            SecureZeroMemory(text, sizeof(text));
            return FALSE;
        }
        text[size] = 0;
        assign(&config[offsets[i] / 4], text);
    }
    SecureZeroMemory(text, sizeof(text));
    const unsigned rule_offsets[] = { 0x12c, 0x16c, 0x184, 0x1b4 };
    for (unsigned i = 0; i < ARRAYSIZE(rule_offsets); ++i) {
        uint16_t size;
        if (fread(&size, sizeof(size), 1, stdin) != 1 || size > 32768) return FALSE;
        char *rules = calloc((size_t)size + 1, 1);
        if (rules == NULL) return FALSE;
        BOOL ok = fread(rules, 1, size, stdin) == size && memchr(rules, 0, size) == NULL;
        if (ok) assign(&config[rule_offsets[i] / 4], rules);
        free(rules);
        if (!ok) return FALSE;
    }
    uint16_t key_size;
    if (fread(&key_size, sizeof(key_size), 1, stdin) != 1 || key_size >= sizeof(text) ||
        (key_size != 0 && session_id == 0)) return FALSE;
    BOOL key_ok = fread(text, 1, key_size, stdin) == key_size && memchr(text, 0, key_size) == NULL;
    if (key_ok && key_size != 0) {
        text[key_size] = 0;
        assign(&config[0x244 / 4], text);
    }
    SecureZeroMemory(text, sizeof(text));
    if (!key_ok) return FALSE;
    return TRUE;
}

/* Rust checks the DLL hash and isolates the transport before calling with a grant. */
static BOOL verify_start(HMODULE engine, BOOL local, FARPROC address, stop_engine stop,
    const wchar_t *bridge_path, HMODULE adapter, BOOL live) {
    int result;
    int stopped;
    if (local) {
        union { FARPROC proc; start_process typed; } start = { .proc = address };
        uint32_t config[0x420 / 4] = {0};
        uint32_t error[0x18 / 4] = {0};
        /* Only the fields read before the empty proxy_info rejection path. */
        config[0x014 / 4] = 15;
        config[0x1e4 / 4] = UINT32_MAX;
        config[0x1e8 / 4] = 0x200000;
        config[0x1ec / 4] = 0x400000;
        config[0x1f0 / 4] = 1;
        config[0x268 / 4] = 7;
        error[0x14 / 4] = 15;
        result = start.typed(config, error);
        stopped = stop();
    } else {
        union { FARPROC proc; start_route typed; } start = { .proc = address };
        const uintptr_t base = (uintptr_t)engine;
        const construct_config construct = (construct_config)(base + 0xcaf20);
        const destroy_config destroy = (destroy_config)(base + 0xcba20);
        const assign_string assign = (assign_string)(base + 0x4f9d0);
        uint32_t config[0x4f0 / 4] = {0};
        construct(config);
        if ((config[0] & 0xffff) != 0x8630) {
            destroy(config);
            return FALSE;
        }
        if (live) {
            if (!read_start_grant(config, assign)) {
                destroy(config);
                return FALSE;
            }
        } else {
            assign(&config[0x04 / 4], "127.0.0.1");
            config[0x34 / 4] = 42000;
        }
        if (bridge_path != NULL) {
            const append_wide append = (append_wide)(base + 0x1bd30);
            append(&config[0x2d0 / 4], bridge_path, wcslen(bridge_path));
            if (config[0x2e0 / 4] != wcslen(bridge_path)) {
                destroy(config);
                return FALSE;
            }
            config[0x2e8 / 4] = 1;
            const char *port = getenv("UU_TUN_PORT");
            if (port == NULL) {
                destroy(config);
                return FALSE;
            }
            config[0x1e4 / 4] = strtoul(port, NULL, 10);
            config[0x45c / 4] = (uint32_t)(uintptr_t)discard_fixture_statistics;
        }
        result = start.typed(config);
        if (bridge_path != NULL && result == 0) {
            if (live) {
                typedef BOOL (WINAPI *notify)(void);
                union { FARPROC proc; notify typed; } ready = {
                    .proc = GetProcAddress(adapter, "UURouteReady"),
                };
                if (ready.proc == NULL || !ready.typed()) {
                    stop();
                    destroy(config);
                    return FALSE;
                }
                int command;
                while ((command = fgetc(stdin)) == '0' || command == '1') {
                    union { FARPROC proc; void (__cdecl *typed)(void); } update = {
                        .proc = GetProcAddress(engine, command == '1' ?
                            "tun2proxy_domain_hook_up" : "tun2proxy_domain_hook_down"),
                    };
                    if (update.proc == NULL) {
                        stop();
                        destroy(config);
                        return FALSE;
                    }
                    update.typed();
                    puts(command == '1' ? "domain_hook=enabled" : "domain_hook=disabled");
                    fflush(stdout);
                }
            } else {
                (void)fgetc(stdin);
            }
        }
        stopped = stop();
        destroy(config);
    }
    printf("start_result=%d\nstop_result=%d\n", result, stopped);
    return !local || (result == -3 && stopped == -1);
}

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
    BOOL test_bridge = argc == 3 && !local && wcscmp(argv[2], L"bridge_fixture") == 0;
    BOOL live_bridge = argc == 3 && !local && wcscmp(argv[2], L"bridge_live") == 0;
    if ((argc >= 2 && !local && wcscmp(argv[1], L"tun2proxy") != 0) ||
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
    BOOL ready = (!test_start && !test_bridge && !live_bridge) ||
        (has_start && has_stop && verify_start(engine, local, start, stop.typed, bridge_path, adapter, live_bridge));
    FreeLibrary(engine);
    if (adapter != NULL) FreeLibrary(adapter);
    return has_start && has_stop && cold_stop && capture && ready ? 0 : 4;
}
