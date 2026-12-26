#pragma once
#include <stdint.h>

typedef int (__cdecl *start_process)(const void *, void *);

/* Verified x86 5267 layout. Keep all external storage alive through stop. */
struct process_config {
    uint32_t words[0x600 / 4];
    uint32_t heads[4][12];
};

static void initialize(struct process_config *object, unsigned short netask) {
    uint32_t *config = object->words;
    config[0x1e4 / 4] = config[0x1f4 / 4] = 2126;
    config[0x1e8 / 4] = 0x200000;
    config[0x1ec / 4] = 0x400000;
    config[0x1f0 / 4] = 1;
    config[0x268 / 4] = 7;
    config[0x2d8 / 4] = config[0x328 / 4] = netask;
    const unsigned offsets[] = {0x2b8, 0x2e8, 0x32c, 0x374};
    for (unsigned i = 0; i < ARRAYSIZE(offsets); ++i) {
        uint32_t *head = object->heads[i];
        head[0] = head[1] = head[2] = (uintptr_t)head;
        head[3] = 0x101;
        config[offsets[i] / 4] = (uintptr_t)head;
    }
}

static void set_text(struct process_config *object, unsigned offset, const char *text) {
    uint32_t *field = object->words + offset / 4;
    size_t n = strlen(text);
    if (n < 16) memcpy(field, text, n + 1);
    else field[0] = (uintptr_t)text;
    field[4] = n;
    field[5] = n < 16 ? 15 : n;
}
