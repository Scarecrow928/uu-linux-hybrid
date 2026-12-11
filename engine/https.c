#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>

#define PAYLOAD_CAPACITY 16384

static BOOL read_exact(HANDLE input, void *target, DWORD size) {
    unsigned char *bytes = target;
    while (size != 0) {
        DWORD count = 0;
        if (!ReadFile(input, bytes, size, &count, NULL) || count == 0) {
            return FALSE;
        }
        bytes += count;
        size -= count;
    }
    return TRUE;
}

static HANDLE read_mapping(HANDLE input, const wchar_t *name) {
    uint32_t size = 0;
    if (!read_exact(input, &size, sizeof(size)) || size == 0 || size >= PAYLOAD_CAPACITY) {
        return NULL;
    }

    HANDLE mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
        0, PAYLOAD_CAPACITY, name);
    if (mapping == NULL) {
        return NULL;
    }
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(mapping);
        return NULL;
    }
    void *view = MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, PAYLOAD_CAPACITY);
    if (view == NULL || !read_exact(input, view, size)) {
        if (view != NULL) {
            UnmapViewOfFile(view);
        }
        CloseHandle(mapping);
        return NULL;
    }
    UnmapViewOfFile(view);
    return mapping;
}

static DWORD WINAPI stop_on_input(LPVOID context) {
    char byte;
    DWORD count;
    ReadFile(GetStdHandle(STD_INPUT_HANDLE), &byte, 1, &count, NULL);
    SetEvent((HANDLE)context);
    return 0;
}

int wmain(void) {
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    const wchar_t *names[] = {
        L"Local\\HTTPS_SERVER_CDN_CONFIG",
        L"Local\\HTTP_SERVER_ACC_DOMAIN",
        L"Local\\HTTP_SERVER_CDN_OFFSET",
        L"Global\\HTTPS_PROXY_STATISTICS",
    };
    HANDLE mappings[ARRAYSIZE(names)] = {0};
    for (unsigned i = 0; i != ARRAYSIZE(names); ++i) {
        mappings[i] = read_mapping(input, names[i]);
        if (mappings[i] == NULL) {
            return 2;
        }
    }

    HANDLE stop = CreateEventA(NULL, TRUE, FALSE, "UULinuxHybridHTTPSStop");
    if (stop == NULL || GetLastError() == ERROR_ALREADY_EXISTS) {
        return 3;
    }

    HANDLE job = CreateJobObjectW(NULL, NULL);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {0};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (job == NULL || !SetInformationJobObject(job, JobObjectExtendedLimitInformation,
        &limits, sizeof(limits))) {
        return 4;
    }

    STARTUPINFOW startup = {.cb = sizeof(startup)};
    PROCESS_INFORMATION child = {0};
    if (!CreateProcessW(L"uu_neths_helper.exe", NULL, NULL, NULL, FALSE,
        CREATE_SUSPENDED, NULL, NULL, &startup, &child)) {
        return 5;
    }
    if (!AssignProcessToJobObject(job, child.hProcess)) {
        TerminateProcess(child.hProcess, 6);
        return 6;
    }
    HANDLE reader = CreateThread(NULL, 0, stop_on_input, stop, 0, NULL);
    if (reader == NULL || ResumeThread(child.hThread) == (DWORD)-1) {
        return 6;
    }
    CloseHandle(child.hThread);

    HANDLE watched[] = {child.hProcess, stop};
    DWORD wait = WaitForMultipleObjects(ARRAYSIZE(watched), watched, FALSE, INFINITE);
    if (wait == WAIT_OBJECT_0 + 1) {
        wait = WaitForSingleObject(child.hProcess, 3000);
    }
    DWORD status = 1;
    if (wait != WAIT_OBJECT_0 || !GetExitCodeProcess(child.hProcess, &status)) {
        status = 1;
    }
    CloseHandle(job);
    CloseHandle(child.hProcess);
    CloseHandle(reader);
    for (unsigned i = 0; i != ARRAYSIZE(mappings); ++i) {
        CloseHandle(mappings[i]);
    }
    return status == 0 ? 0 : 7;
}
