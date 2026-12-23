// Counts the heap blocks that are freed with a given value still inside. main.swift arms it around one call.
#include <malloc/malloc.h>
#include <stdlib.h>
#include <string.h>

static const char *needle;
static size_t needle_len;
static int hits;

void spy_start(const char *value, size_t len) {
    needle = value;
    needle_len = len;
    hits = 0;
}

int spy_stop(void) {
    needle = NULL;
    return hits;
}

static void look(void *block) {
    if (needle && block && memmem(block, malloc_size(block), needle, needle_len)) hits++;
}

static void spy_free(void *block) {
    look(block);
    free(block);
}

static void *spy_realloc(void *block, size_t size) {
    look(block);
    return realloc(block, size);
}

__attribute__((used, section("__DATA,__interpose"))) static struct {
    const void *replacement, *original;
} interpose[] = {
    {(const void *)spy_free, (const void *)free},
    {(const void *)spy_realloc, (const void *)realloc},
};
