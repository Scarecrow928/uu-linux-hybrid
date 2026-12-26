#pragma once
#include <windows.h>

_Static_assert(sizeof(void *) == 4 && sizeof(wchar_t) == 2, "Windows x86 ABI required");
typedef int (__cdecl *stop_engine)(void);

HMODULE prepare_bridge(HMODULE engine, const wchar_t *path, BOOL live);
BOOL prepare_dns_capture(HMODULE engine, HMODULE adapter);
BOOL run_route(HMODULE engine, FARPROC address, stop_engine stop,
    const wchar_t *bridge_path, HMODULE adapter, BOOL live);
enum process_fixture { ECHO_ONLY, MATCHED, UNMATCHED };
BOOL check_process(FARPROC address, stop_engine stop, enum process_fixture fixture);
