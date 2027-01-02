#ifndef JITER_TTL65_H
#define JITER_TTL65_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Read-only TTL/Hop Limit diagnostics.
 *
 * The input packet is const and is never modified. This module does not rewrite
 * TTL, Hop Limit, MSS, checksums, or any other packet field.
 */
typedef enum {
    JITER_TTL65_OK = 0,
    JITER_TTL65_SKIPPED_OFF = 1,
    JITER_TTL65_ERR_ARG = -1,
    JITER_TTL65_ERR_BOUNDS = -2,
    JITER_TTL65_ERR_VERSION = -3,
    JITER_TTL65_ERR_IHL = -4,
    JITER_TTL65_ERR_LENGTH = -5,
    JITER_TTL65_ERR_CHECKSUM = -6,
    JITER_TTL65_ERR_JUMBO = -7
} JiterTtl65Status;

/* checksum_valid values in JiterTtl65Report. */
#define JITER_TTL65_CHECKSUM_INVALID 0u
#define JITER_TTL65_CHECKSUM_VALID 1u
#define JITER_TTL65_CHECKSUM_NOT_EVALUATED 2u

typedef struct {
    JiterTtl65Status status;
    uint8_t ip_version;          /* 4, 6, or 0 when not determined */
    uint8_t ttl_or_hop_limit;    /* IPv4 TTL or IPv6 Hop Limit */
    uint16_t header_len;         /* IPv4 IHL*4 or fixed IPv6 40 */
    uint32_t total_len;          /* IP total length, including header */
    uint32_t payload_len;        /* IP payload length, excluding header */
    size_t trailing_bytes;       /* bytes beyond the IP total length */
    uint8_t ttl65_match;         /* 1 when TTL/Hop Limit is exactly 65 */
    uint8_t checksum_valid;      /* JITER_TTL65_CHECKSUM_* value */
} JiterTtl65Report;

/*
 * Inspect one packet without modifying it.
 *
 * enabled == 0 returns SKIPPED_OFF before looking at the packet. Trailing bytes
 * beyond the IP total length are reported rather than treated as packet data.
 * IPv6 payload length zero is rejected as an unsupported jumbogram.
 */
JiterTtl65Status jiter_ttl65_inspect(
    const uint8_t* raw,
    size_t len,
    uint8_t enabled,
    JiterTtl65Report* out_report);

/* Protocol-specific entry points for diagnostics and tests. */
JiterTtl65Status jiter_ttl65_inspect_ipv4(
    const uint8_t* raw,
    size_t len,
    JiterTtl65Report* out_report);

JiterTtl65Status jiter_ttl65_inspect_ipv6(
    const uint8_t* raw,
    size_t len,
    JiterTtl65Report* out_report);

#ifdef __cplusplus
}
#endif

#endif /* JITER_TTL65_H */
