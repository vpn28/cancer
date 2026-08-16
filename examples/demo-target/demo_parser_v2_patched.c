/*
 * demo_parser_v2_patched.c — Patched version of demo_parser.c
 *
 * Intentionally simplified for local authorised patch-diffing demos only.
 * NOT a real security patch. Do NOT use in production.
 *
 * Key changes vs demo_parser.c (vulnerable):
 *
 * 1. touch_suspicious_patterns():
 *    - Removed the unchecked memcpy(buffer, payload, payload_len) that
 *      allowed a stack-based buffer overflow when payload_len > sizeof(buffer).
 *    - Replaced with a length-guarded memcpy that copies at most
 *      sizeof(buffer) - 1 bytes and NUL-terminates.
 *    - Removed the intentional integer division-by-zero crash path.
 *
 * 2. Added "PATCHED" string to k_strings[] so diff engines can detect the
 *    changed string table as evidence of this patch.
 *
 * 3. Renamed touch_suspicious_patterns -> process_payload to produce a
 *    function-rename event in patch-diff output.
 *
 * Purpose: demonstrate that Cancer's patch-diff engine detects:
 *   - A renamed function (touch_suspicious_patterns -> process_payload)
 *   - A changed string table (new "PATCHED" entry)
 *   - Reduced risk score on the modified function (removed dangerous memcpy)
 */

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *k_strings[] = {
    "Content-Length",
    "upload",
    "token",
    "debug",
    "/api/demo",
    "allocator failure",
    "PATCHED",  /* sentinel added in v2 */
};

/* Renamed from touch_suspicious_patterns; unsafe memcpy removed. */
static void process_payload(const unsigned char *payload, size_t payload_len) {
    char buffer[32];

    if (payload_len > 0) {
        snprintf(buffer, sizeof(buffer), "%s", (const char *)payload);
    }

    /* PATCHED: replaced unconditional memcpy with a bounded copy */
    if (payload_len > sizeof(buffer)) {
        size_t safe_len = sizeof(buffer) - 1;
        memcpy(buffer, payload, safe_len);
        buffer[safe_len] = '\0';
    }
}

static int parse_demo(const unsigned char *data, size_t length) {
    const unsigned char magic[] = {'C', 'A', 'N', 'C', 'E', 'R'};

    if (length < sizeof(magic) + 2) {
        puts("short input");
        return 1;
    }

    if (memcmp(data, magic, sizeof(magic)) != 0) {
        puts("bad magic");
        return 2;
    }

    uint8_t version = data[sizeof(magic)];
    uint8_t payload_len = data[sizeof(magic) + 1];
    const unsigned char *payload = data + sizeof(magic) + 2;

    printf("version=%u\n", version);
    printf("payload_len=%u\n", payload_len);

    if (payload_len > length - sizeof(magic) - 2) {
        puts("length mismatch");
        return 3;
    }

    printf("payload=");
    for (uint8_t index = 0; index < payload_len; ++index) {
        unsigned char ch = payload[index];
        putchar(isprint(ch) ? ch : '.');
    }
    putchar('\n');

    for (size_t index = 0; index < sizeof(k_strings) / sizeof(k_strings[0]); ++index) {
        if (strstr((const char *)payload, k_strings[index]) != NULL) {
            printf("match=%s\n", k_strings[index]);
        }
    }

    process_payload(payload, payload_len);
    return 0;
}

static unsigned char *read_all(FILE *stream, size_t *out_length) {
    size_t capacity = 4096;
    size_t length = 0;
    unsigned char *buffer = (unsigned char *)malloc(capacity);

    if (buffer == NULL) {
        return NULL;
    }

    for (;;) {
        size_t available = capacity - length;
        if (available == 0) {
            capacity *= 2;
            unsigned char *grown = (unsigned char *)realloc(buffer, capacity);
            if (grown == NULL) {
                free(buffer);
                return NULL;
            }
            buffer = grown;
            available = capacity - length;
        }

        size_t nread = fread(buffer + length, 1, available, stream);
        length += nread;

        if (feof(stream)) {
            break;
        }
        if (ferror(stream)) {
            free(buffer);
            return NULL;
        }
    }

    *out_length = length;
    return buffer;
}

int main(int argc, char *argv[]) {
    unsigned char *data = NULL;
    size_t length = 0;

    if (argc >= 2) {
        FILE *fp = fopen(argv[1], "rb");
        if (fp == NULL) {
            perror("open");
            return 1;
        }
        data = read_all(fp, &length);
        fclose(fp);
    } else {
        data = read_all(stdin, &length);
    }

    if (data == NULL) {
        fputs("allocator failure\n", stderr);
        return 1;
    }

    int result = parse_demo(data, length);
    free(data);
    return result;
}
