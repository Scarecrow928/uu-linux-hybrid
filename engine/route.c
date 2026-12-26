#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <io.h>

#include "compat.h"

typedef int (__cdecl *start_route)(const void *);
typedef void *(__thiscall *construct_config)(void *);
typedef void (__thiscall *destroy_config)(void *);
typedef void *(__thiscall *assign_string)(void *, const char *);
typedef void *(__thiscall *append_wide)(void *, const wchar_t *, size_t);
enum {
    ROUTE_SIZE = 0x4f0,
    ROUTE_TAG = 0x8630,
    RVA_CONSTRUCT = 0xd25b0,
    RVA_DESTROY = 0xd3110,
    RVA_ASSIGN = 0x54710,
    RVA_APPEND = 0x21e00,
};

/* Validate each field's alignment and extent at compile time. */
#define FIELD(name, offset, width, size) \
    _Static_assert((offset) + (width) <= (size), #name " outside object"); \
    enum { name = (offset) }
#define WORD(name, offset, width, size) \
    _Static_assert((offset) % 4 == 0, #name " unaligned"); \
    FIELD(name, offset, width, size)

WORD(ROUTE_NODE, 0x04, 24, ROUTE_SIZE);
WORD(ROUTE_PORT, 0x34, 4, ROUTE_SIZE);
WORD(ROUTE_SESSION_ID, 0x70, 4, ROUTE_SIZE);
WORD(ROUTE_DOMAIN_HOOK, 0x74, 4, ROUTE_SIZE);
WORD(ROUTE_SNI_HOSTS, 0x12c, 24, ROUTE_SIZE);
WORD(ROUTE_SNI_IP, 0x144, 24, ROUTE_SIZE);
WORD(ROUTE_SNI_PORTS, 0x15c, 12, ROUTE_SIZE);
WORD(ROUTE_NETASK_PORT, 0x168, 4, ROUTE_SIZE);
WORD(ROUTE_RESOLVE_HOSTS, 0x16c, 24, ROUTE_SIZE);
WORD(ROUTE_DISABLE_HOSTS, 0x184, 24, ROUTE_SIZE);
WORD(ROUTE_ACL, 0x1b4, 24, ROUTE_SIZE);
WORD(ROUTE_TUN_PORT, 0x1e4, 4, ROUTE_SIZE);
WORD(ROUTE_SESSION_KEY, 0x244, 24, ROUTE_SIZE);
FIELD(ROUTE_UDP_OVER_TCP, 0x2cf, 1, ROUTE_SIZE);
WORD(ROUTE_BRIDGE_PATH, 0x2d0, 24, ROUTE_SIZE);
WORD(ROUTE_BRIDGE_LENGTH, 0x2e0, 4, ROUTE_SIZE);
WORD(ROUTE_BRIDGE_ENABLED, 0x2e8, 4, ROUTE_SIZE);
WORD(ROUTE_UDP_EXTENSION, 0x2ec, 4, ROUTE_SIZE);
FIELD(ROUTE_DNS_FLAGS, 0x330, 4, ROUTE_SIZE);
WORD(ROUTE_USERNAME, 0x338, 24, ROUTE_SIZE);
WORD(ROUTE_PASSWORD, 0x350, 24, ROUTE_SIZE);
WORD(ROUTE_GAME, 0x368, 24, ROUTE_SIZE);
FIELD(ROUTE_SESSION_FLAGS, 0x418, 3, ROUTE_SIZE);
WORD(ROUTE_STATISTICS, 0x45c, 4, ROUTE_SIZE);
#undef WORD
#undef FIELD

static const struct {
    const char *import;
    const char *replacement;
} capture_imports[] = {
    { "uufp_c", "pcap_compile" },
    { "uufp_fad", "pcap_freealldevs" },
    { "uufp_snb", "pcap_setnonblock" },
    { "uufp_getev", "pcap_getevent" },
    { "uufp_fad_e", "pcap_findalldevs_ex" },
    { "uufp_close", "pcap_close" },
    { "uufp_open", "pcap_open" },
    { "uufp_n_e", "pcap_next_ex" },
    { "uufp_sf", "pcap_setfilter" },
};

static void __cdecl discard_fixture_statistics(const void *session, const void *sent,
    const void *received) {
    (void)session;
    (void)sent;
    (void)received;
}

/* Only inspect the loaded PE32 image already fingerprinted by Rust. The
   loader resolved FirstThunk, so read names from OriginalFirstThunk. */
static FARPROC *find_import(HMODULE engine, const char *library, const char *name) {
    BYTE *base = (BYTE *)engine;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    const IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    const IMAGE_IMPORT_DESCRIPTOR *imports = (const IMAGE_IMPORT_DESCRIPTOR *)(base + dir.VirtualAddress);
    for (DWORD i = 0; i < dir.Size / sizeof(*imports) && imports[i].Name; ++i) {
        const IMAGE_IMPORT_DESCRIPTOR *dll = &imports[i];
        if (_stricmp((const char *)(base + dll->Name), library)) continue;
        if (!dll->OriginalFirstThunk || !dll->FirstThunk) return NULL;
        const IMAGE_THUNK_DATA *names = (const IMAGE_THUNK_DATA *)(base + dll->OriginalFirstThunk);
        for (size_t j = 0; names[j].u1.AddressOfData; ++j) {
            if (IMAGE_SNAP_BY_ORDINAL(names[j].u1.Ordinal)) continue;
            const IMAGE_IMPORT_BY_NAME *symbol =
                (const IMAGE_IMPORT_BY_NAME *)(base + names[j].u1.AddressOfData);
            if (!strcmp((const char *)symbol->Name, name))
                return (FARPROC *)(base + dll->FirstThunk) + j;
        }
    }
    return NULL;
}

static BOOL replace_import(HMODULE engine, const char *library, const char *name,
    HMODULE adapter, const char *replacement) {
    FARPROC *entry = find_import(engine, library, name);
    FARPROC proc = GetProcAddress(adapter, replacement);
    DWORD protection;
    if (entry == NULL || *entry == NULL || proc == NULL ||
        !VirtualProtect(entry, sizeof(*entry), PAGE_READWRITE, &protection))
        return FALSE;
    *entry = proc;
    return VirtualProtect(entry, sizeof(*entry), protection, &protection);
}

HMODULE prepare_bridge(HMODULE engine, const wchar_t *path, BOOL live) {
    HMODULE adapter = LoadLibraryExW(path, NULL,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (adapter == NULL) return NULL;
    if (!replace_import(engine, "iphlpapi.dll", "InitializeUnicastIpAddressEntry",
            adapter, "UUInitializeUnicastIpAddressEntry") ||
        !replace_import(engine, "iphlpapi.dll", "DeleteUnicastIpAddressEntry",
            adapter, "UUDeleteUnicastIpAddressEntry") ||
        !replace_import(engine, "iphlpapi.dll", "CreateUnicastIpAddressEntry",
            adapter, "UUCreateUnicastIpAddressEntry") ||
        (live && !replace_import(engine, "kernel32.dll", "OutputDebugStringA", adapter, "UURouteLog"))) return NULL;
    return adapter;
}

BOOL prepare_dns_capture(HMODULE engine, HMODULE adapter) {
    HMODULE capture = LoadLibraryExW(L"wpcap.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (capture == NULL) return FALSE;
    for (unsigned i = 0; i < ARRAYSIZE(capture_imports); ++i) {
        if (!replace_import(engine, "uu_fp.dll", capture_imports[i].import,
                capture, capture_imports[i].replacement)) return FALSE;
    }
    return replace_import(engine, "uu_fp.dll", "uufp_sp", adapter, "UUSendCapturePacket");
}

static BOOL read_start_grant(uint32_t *config, assign_string assign) {
    uint16_t ports[2];
    _setmode(_fileno(stdin), _O_BINARY);
    if (fread(ports, sizeof(ports[0]), ARRAYSIZE(ports), stdin) != ARRAYSIZE(ports) ||
        ports[0] == 0 || ports[1] == 0) return FALSE;
    config[ROUTE_PORT / 4] = ports[0];
    config[ROUTE_NETASK_PORT / 4] = ports[1];
    if (fread(&config[ROUTE_SNI_PORTS / 4], sizeof(uint32_t), 3, stdin) != 3) return FALSE;
    int dns_mask = fgetc(stdin);
    if (dns_mask != UINT8_MAX) {
        if (dns_mask < 0 || dns_mask > 0x0f) return FALSE;
        for (unsigned bit = 0; bit < 4; ++bit)
            ((BYTE *)config)[ROUTE_DNS_FLAGS + bit] = (dns_mask >> bit) & 1;
    }
    uint32_t session_id;
    BYTE session_options[6];
    if (fread(&session_id, sizeof(session_id), 1, stdin) != 1 ||
        fread(session_options, 1, sizeof(session_options), stdin) != sizeof(session_options)) return FALSE;
    for (size_t i = 0; i < ARRAYSIZE(session_options); ++i) {
        if ((i != 1 && session_options[i] > 1) ||
            (session_id == 0 && session_options[i] != 0)) return FALSE;
    }
    config[ROUTE_SESSION_ID / 4] = session_id;
    config[ROUTE_DOMAIN_HOOK / 4] = session_options[0];
    config[ROUTE_UDP_EXTENSION / 4] = session_options[1];
    ((BYTE *)config)[ROUTE_UDP_OVER_TCP] = session_options[2];
    memcpy((BYTE *)config + ROUTE_SESSION_FLAGS, session_options + 3, 3);
    const unsigned offsets[] = { ROUTE_NODE, ROUTE_USERNAME, ROUTE_PASSWORD, ROUTE_GAME };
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
    const unsigned rule_offsets[] = {
        ROUTE_SNI_HOSTS, ROUTE_SNI_IP, ROUTE_RESOLVE_HOSTS, ROUTE_DISABLE_HOSTS, ROUTE_ACL
    };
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
        assign(&config[ROUTE_SESSION_KEY / 4], text);
    }
    SecureZeroMemory(text, sizeof(text));
    if (!key_ok) return FALSE;
    return TRUE;
}

BOOL run_route(HMODULE engine, FARPROC address, stop_engine stop,
    const wchar_t *bridge_path, HMODULE adapter, BOOL live) {
    int result, stopped;
    union { FARPROC proc; start_route typed; } start = { .proc = address };
    const uintptr_t base = (uintptr_t)engine;
    const construct_config construct = (construct_config)(base + RVA_CONSTRUCT);
    const destroy_config destroy = (destroy_config)(base + RVA_DESTROY);
    const assign_string assign = (assign_string)(base + RVA_ASSIGN);
    uint32_t config[ROUTE_SIZE / 4] = {0};
    construct(config);
    if ((config[0] & 0xffff) != ROUTE_TAG) {
        destroy(config);
        return FALSE;
    }
    if (live) {
        if (!read_start_grant(config, assign)) {
            destroy(config);
            return FALSE;
        }
    } else {
        assign(&config[ROUTE_NODE / 4], "127.0.0.1");
        config[ROUTE_PORT / 4] = 42000;
    }
    if (bridge_path != NULL) {
        const append_wide append = (append_wide)(base + RVA_APPEND);
        append(&config[ROUTE_BRIDGE_PATH / 4], bridge_path, wcslen(bridge_path));
        if (config[ROUTE_BRIDGE_LENGTH / 4] != wcslen(bridge_path)) {
            destroy(config);
            return FALSE;
        }
        config[ROUTE_BRIDGE_ENABLED / 4] = 1;
        const char *port = getenv("UU_TUN_PORT");
        if (port == NULL) {
            destroy(config);
            return FALSE;
        }
        config[ROUTE_TUN_PORT / 4] = strtoul(port, NULL, 10);
        config[ROUTE_STATISTICS / 4] = (uint32_t)(uintptr_t)discard_fixture_statistics;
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
            BOOL reported[2] = {FALSE, FALSE};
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
                if (!reported[command - '0']) {
                    reported[command - '0'] = TRUE;
                    puts(command == '1' ? "domain_hook=enabled" : "domain_hook=disabled");
                    fflush(stdout);
                }
            }
        } else {
            (void)fgetc(stdin);
        }
    }
    stopped = stop();
    destroy(config);
    printf("start_result=%d\nstop_result=%d\n", result, stopped);
    return TRUE;
}
