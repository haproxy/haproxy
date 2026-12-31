/*
 * include/haproxy/hash.h
 * Macros for different hashing function.
 *
 * Copyright (C) 2000-2020 Willy Tarreau - w@1wt.eu
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation, version 2.1
 * exclusively.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */

#ifndef _HAPROXY_HASH_H_
#define _HAPROXY_HASH_H_

#include <inttypes.h>

#include <haproxy/xxhash.h>

/* Returns a cheap, keyed signature of the pointer <ptr>. This is *not*
 * cryptographically secure and does *not* claim to even protect the key
 * against leaks. The main goal is to make some tags very hard to predict for
 * an attacker and significantly increase the cost of some attacks. The caller
 * must provide a 128-bit key in key[0..1].
 */
static inline uint64_t unsafe_ptr_sig(const void *ptr, const uint64_t *key)
{
	uintptr_t value = (uintptr_t)ptr;
	uint64_t ret;

#if defined(__x86_64__) && defined(__AES__)
	asm volatile(
		     "movq   %0, %%xmm0\n\t"            // xmm0 = zext(value)
		     "pxor   %1, %%xmm0\n\t"            // xmm0 ^= xmm1 (key)
		     "aesenc %%xmm0, %%xmm0\n\t"        // xmm0 = aesenc(xmm0, xmm0)
		     "aesenc %%xmm0, %%xmm0\n\t"        // xmm0 = aesenc(xmm0, xmm0)
		     "pshufd $0x4e, %%xmm0, %1\n\t"     // %1 = rotl(xmm0, 64)
		     "pxor   %1, %%xmm0\n\t"            // xmm0 ^= %1 (fold two halves)
		     "movq   %%xmm0, %0\n\t"            // ret = xmm0
		     : "+r" (value)
		     : "x" (*(struct { uint64_t h, l; } *)key)
		     : "xmm0");
	ret = value;
#elif defined(__linux__) && defined(__aarch64__) && (defined(__ARM_FEATURE_CRYPTO) || defined(__ARM_FEATURE_AES))
	/* arm does the xor first so we're less flexible and we need a last aese
	 * to get as good a distribution as above.
	 */
        asm volatile(
		     "fmov  d0, %x0\n\t"                    // d0 = zext(value)
		     "aese  v0.16b, %1.16b\n\t"             // v0 = aese(v0 ^ key)
		     "aesmc v0.16b, v0.16b\n\t"             // v0 = aesmc(v0) (mix columns)
		     "aese  v0.16b, %1.16b\n\t"             // v0 = aese(v0 ^ key)
		     "aesmc v0.16b, v0.16b\n\t"             // v0 = aesmc(v0) (mix columns)
		     "aese  v0.16b, %1.16b\n\t"             // v0 = aese(v0 ^ key)
		     "eor   v0.16b, v0.16b, %1.16b\n\t"     // v0 ^= key
		     "ext   v1.16b, v0.16b, v0.16b, #8\n\t" // v1 = rotl(v0, 64)
		     "eor   v0.16b, v0.16b, v1.16b\n\t"     // v0 ^= v1  (fold two halves)
		     "mov   %x0, v0.d[0]\n\t"               // ret = v0
		     : "+r" (value)
		     : "w" (*(struct { uint64_t h, l; } *)key)
		     : "v0", "v1");
	ret = value;
#else
	ret = XXH3(&value, sizeof(value), key[0]) ^ key[1];
#endif
	return ret;
}

unsigned int hash_djb2(const void *input, int len);
unsigned int hash_wt6(const void *input, int len);
unsigned int hash_sdbm(const void *input, int len);
unsigned int hash_crc32(const void *input, int len);
uint32_t hash_crc32c(const void *input, int len);

#endif /* _HAPROXY_HASH_H_ */
