#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_HEADER_NAME 64
#define MAX_HEADER_VALUE 256
#define MAX_BODY_ALLOC 65536U

typedef struct {
    char name[MAX_HEADER_NAME];
    char value[MAX_HEADER_VALUE];
    int has_content_length;
    uint32_t content_length;
    uint32_t frame_alloc_size;
} HttpHeader;

static int equals_ignore_case(const char *a, const char *b) {
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

/*
 * Parses a single HTTP header line of the form "Name: Value".
 * Returns 0 on success, -1 on invalid input.
 */
int parse_http_header_line(const char *line, HttpHeader *out) {
    if (line == NULL || out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    const char *colon = strchr(line, ':');
    if (colon == NULL || colon == line) {
        return -1;
    }

    size_t name_len = (size_t)(colon - line);
    const char *val_start = colon + 1;
    while (*val_start == ' ' || *val_start == '\t') {
        val_start++;
    }
    size_t val_len = strlen(val_start);

    /* VULNERABLE (CWE-120): No bounds check against MAX_HEADER_NAME or MAX_HEADER_VALUE */
    memcpy(out->name, line, name_len);
    out->name[name_len] = '\0';

    memcpy(out->value, val_start, val_len);
    out->value[val_len] = '\0';

    if (equals_ignore_case(out->name, "Content-Length")) {
        char *endptr = NULL;
        errno = 0;
        unsigned long parsed_len = strtoul(out->value, &endptr, 10);
        if (endptr == out->value || *endptr != '\0' || errno == ERANGE) {
            return -1;
        }
        /* VULNERABLE (CWE-190): Unchecked cast & +16U framing overhead can wrap uint32_t */
        uint32_t raw_len = (uint32_t)parsed_len;
        uint32_t total_frame = raw_len + 16U;
        if (total_frame < 16U && raw_len > 0U) {
            /* Wraparound happened after arithmetic overflow */
            out->frame_alloc_size = total_frame;
        } else {
            out->frame_alloc_size = total_frame;
        }
        out->has_content_length = 1;
        out->content_length = raw_len;
    }

    return 0;
}

int main(int argc, char **argv) {
    if (argc != 3 || strcmp(argv[1], "--line") != 0) {
        fprintf(stderr, "Usage: %s --line \"Header: Value\"\n", argv[0]);
        return 2;
    }

    HttpHeader hdr;
    if (parse_http_header_line(argv[2], &hdr) != 0) {
        printf("STATUS=REJECTED\n");
        return 1;
    }

    printf("STATUS=OK name=%s value=%s has_cl=%d cl=%u frame=%u\n",
           hdr.name, hdr.value, hdr.has_content_length,
           hdr.content_length, hdr.frame_alloc_size);
    return 0;
}
