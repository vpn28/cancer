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
};

static void touch_suspicious_patterns(const unsigned char *payload, size_t payload_len) {
    volatile int guard = 0;
    char buffer[32];

    if (payload_len > 0 && payload[0] == '!' && payload_len > 4) {
        /* Toy crash path for local demo triage only. */
        guard = 1 / (payload[1] == '!' ? 0 : 1);
    }

    if (payload_len > 0) {
        snprintf(buffer, sizeof(buffer), "%s", (const char *)payload);
    }

    if (payload_len > sizeof(buffer)) {
        memcpy(buffer, payload, payload_len);
    }

    if (guard) {
        puts(buffer);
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

    touch_suspicious_patterns(payload, payload_len);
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

        size_t bytes_read = fread(buffer + length, 1, available, stream);
        length += bytes_read;
        if (bytes_read == 0) {
            break;
        }
    }

    *out_length = length;
    return buffer;
}

int main(int argc, char **argv) {
    size_t length = 0;
    unsigned char *buffer = NULL;
    int exit_code = 0;

    if (argc > 2) {
        fprintf(stderr, "usage: %s [file|-]\n", argv[0]);
        return 1;
    }

    if (argc == 1 || strcmp(argv[1], "-") == 0) {
        buffer = read_all(stdin, &length);
    } else {
        FILE *file = fopen(argv[1], "rb");
        if (file == NULL) {
            perror("fopen");
            return 1;
        }
        buffer = read_all(file, &length);
        fclose(file);
    }

    if (buffer == NULL) {
        fprintf(stderr, "read failure\n");
        return 1;
    }

    exit_code = parse_demo(buffer, length);
    free(buffer);
    return exit_code;
}