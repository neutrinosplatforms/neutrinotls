/*
 * Test crypto primitives against known test vectors
 */

#include <stdio.h>
#include <string.h>
#include "tls13.h"

void print_hex(const char *label, const uint8_t *data, size_t len) {
    printf("%s: ", label);
    for (size_t i = 0; i < len; i++) printf("%02x", data[i]);
    printf("\n");
}

int test_sha256(void) {
    printf("\n=== SHA-256 Test ===\n");

    /* Empty string: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 */
    uint8_t hash[32];
    sha256((uint8_t*)"", 0, hash);
    print_hex("SHA256('')", hash, 32);

    uint8_t expected[] = {0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
                          0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
                          0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
                          0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55};
    if (memcmp(hash, expected, 32) == 0) {
        printf("SHA256 empty string: PASS\n");
        return 0;
    } else {
        printf("SHA256 empty string: FAIL\n");
        print_hex("Expected", expected, 32);
        return 1;
    }
}

int test_chacha20_poly1305(void) {
    printf("\n=== ChaCha20-Poly1305 Test (RFC 7539 Section 2.8.2) ===\n");

    /* RFC 7539 test vector */
    uint8_t key[32] = {
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
    };
    uint8_t nonce[12] = {
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43,
        0x44, 0x45, 0x46, 0x47
    };
    uint8_t aad[12] = {
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3,
        0xc4, 0xc5, 0xc6, 0xc7
    };
    uint8_t plaintext[] = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    size_t plaintext_len = strlen((char*)plaintext);

    uint8_t expected_ciphertext[] = {
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc,
        0x53, 0xef, 0x7e, 0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe,
        0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e,
        0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
        0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6,
        0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c,
        0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4,
        0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
        0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65,
        0x86, 0xce, 0xc6, 0x4b, 0x61, 0x16
    };
    uint8_t expected_tag[16] = {
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
        0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91
    };

    uint8_t ciphertext[256];
    uint8_t tag[16];

    chacha20_poly1305_encrypt(key, nonce, aad, sizeof(aad),
                               plaintext, plaintext_len, ciphertext, tag);

    print_hex("Got ciphertext (first 32)", ciphertext, 32);
    print_hex("Exp ciphertext (first 32)", expected_ciphertext, 32);
    print_hex("Got tag", tag, 16);
    print_hex("Exp tag", expected_tag, 16);

    int fail = 0;
    if (memcmp(ciphertext, expected_ciphertext, plaintext_len) != 0) {
        printf("Ciphertext: FAIL\n");
        fail = 1;
    } else {
        printf("Ciphertext: PASS\n");
    }
    if (memcmp(tag, expected_tag, 16) != 0) {
        printf("Tag: FAIL\n");
        fail = 1;
    } else {
        printf("Tag: PASS\n");
    }

    /* Test decryption */
    uint8_t decrypted[256];
    if (chacha20_poly1305_decrypt(key, nonce, aad, sizeof(aad),
                                   expected_ciphertext, plaintext_len,
                                   expected_tag, decrypted)) {
        if (memcmp(decrypted, plaintext, plaintext_len) == 0) {
            printf("Decryption: PASS\n");
        } else {
            printf("Decryption: FAIL (wrong plaintext)\n");
            fail = 1;
        }
    } else {
        printf("Decryption: FAIL (MAC verification failed)\n");
        fail = 1;
    }

    return fail;
}

int main(void) {
    int fail = 0;
    fail += test_sha256();
    fail += test_chacha20_poly1305();

    printf("\n=== Summary ===\n");
    if (fail == 0) {
        printf("All tests passed!\n");
        return 0;
    } else {
        printf("%d test(s) failed\n", fail);
        return 1;
    }
}
