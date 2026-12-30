#ifndef JITER_TTL65_H
#define JITER_TTL65_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    JITER_TTL65_OK = 0,
    JITER_TTL65_SKIPPED_OFF = 1,
    JITER_TTL65_ERR_NULL = -1,
    JITER_TTL65_ERR_SHORT = -2,
    JITER_TTL65_ERR_VERSION = -3,
    JITER_TTL65_ERR_HEADER_LEN = -4,
    JITER_TTL65_ERR_TOTAL_LEN = -5,
    JITER_TTL65_ERR_PAYLOAD_LEN = -6,
    JITER_TTL65_ERR_CHECKSUM = -7,
    JITER_TTL65_ERR_JUMBOGRAM_UNSUPPORTED = -8,
    JITER_TTL65_ERR_EXTENSION_HEADER = -9
} JiterTtl65Status;

typedef struct {
    uint8_t ip_version;
    uint8_t observed_hop_ttl;
    uint16_t header_bytes;
    uint32_t wire_packet_bytes;
    uint16_t ipv4_checksum;
} JiterTtl65Report;

/*
 * Compute the IPv4 header checksum over ihl_bytes.
 *
 * Preconditions:
 *   - hdr points to at least ihl_bytes readable bytes.
 *   - ihl_bytes is in [20, 60] and is a multiple of 4.
 *
 * Returns 0xFFFF for invalid arguments. A return value of 0 means that
 * the supplied header, including its checksum field, verifies correctly.
 */
uint16_t jiter_ttl65_compute_ipv4_checksum(
    const uint8_t* hdr,
    size_t ihl_bytes
);

JiterTtl65Status jiter_ttl65_validate_ipv4(
    const uint8_t* pkt,
    size_t len,
    JiterTtl65Report* out_report
);

JiterTtl65Status jiter_ttl65_validate_ipv6(
    const uint8_t* pkt,
    size_t len,
    JiterTtl65Report* out_report
);

/*
 * Read-only diagnostic entry point.
 *
 * If enabled == 0, returns JITER_TTL65_SKIPPED_OFF immediately, even when
 * pkt is NULL. No packet bytes are ever modified.
 *
 * If out_report is non-NULL, it is cleared before validation and populated
 * only after successful validation. The caller must ensure out_report does
 * not overlap the packet buffer.
 */
JiterTtl65Status jiter_ttl65_inspect(
    const uint8_t* pkt,
    size_t len,
    uint8_t enabled,
    JiterTtl65Report* out_report
);

#ifdef __cplusplus
}
#endif

#endif /* JITER_TTL65_H */
