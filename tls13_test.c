/*
 * TLS 1.3 Client Test
 * Compile: clang -O2 -Wall -o tls13_test tls13_test.c tls13.c
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tls13.h"

int main(int argc, char *argv[]) {
    const char *host = "irclogs.ubuntu.com";
    const char *path = "/";
    int port = 443;

    if (argc >= 2) host = argv[1];
    if (argc >= 3) path = argv[2];

    printf("TLS 1.3 Client Test (Pure C - No External Libraries)\n");
    printf("======================================================\n");
    printf("Host: %s\n", host);
    printf("Path: %s\n", path);
    printf("Port: %d\n\n", port);

    printf("Connecting with TLS 1.3 (ChaCha20-Poly1305 + X25519)...\n");

    uint8_t *response = NULL;
    size_t response_len = 0;

    if (tls13_https_get(host, port, path, &response, &response_len)) {
        printf("SUCCESS! Received %zu bytes\n\n", response_len);

        /* Show first 500 chars of response */
        printf("--- Response (first 500 chars) ---\n");
        size_t show = response_len < 500 ? response_len : 500;
        fwrite(response, 1, show, stdout);
        printf("\n--- End ---\n");

        free(response);
        return 0;
    } else {
        printf("FAILED to connect or receive response\n");
        return 1;
    }
}
