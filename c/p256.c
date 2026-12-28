/*
 * ECDSA over P-256, verify only, from micro-ecc v1.1 (vendored unmodified
 * under uecc/). Every other curve and compressed points are compiled out;
 * 32-bit ARM and AVR get the portable C instead of the assembly, which is
 * not vendored. The digest is hashed in Echo; this file only checks points
 * and signatures.
 */

#define uECC_SUPPORTS_secp160r1 0
#define uECC_SUPPORTS_secp192r1 0
#define uECC_SUPPORTS_secp224r1 0
#define uECC_SUPPORTS_secp256r1 1
#define uECC_SUPPORTS_secp256k1 0
#define uECC_SUPPORT_COMPRESSED_POINT 0

#if !defined(__x86_64__) && !defined(_M_X64) && !defined(__aarch64__) && !defined(_M_ARM64)
#define uECC_PLATFORM uECC_arch_other
#endif

// verify never draws randomness, so skip micro-ecc's OS generator and the libraries it links
#define _UECC_PLATFORM_SPECIFIC_H_
#include "uecc/uECC.c"

/*
 * Whether the 64 byte x || y is a point on P-256 (and not the identity).
 */
int libcrypto_p256_valid(const uint8_t *point)
{
	return uECC_valid_public_key(point, uECC_secp256r1());
}

/*
 * Whether the 64 byte r || s signs the 32 byte digest for the 64 byte x || y.
 */
int libcrypto_p256_verify(const uint8_t *point, const uint8_t *digest, const uint8_t *signature)
{
	return uECC_verify(point, digest, 32, signature, uECC_secp256r1());
}
