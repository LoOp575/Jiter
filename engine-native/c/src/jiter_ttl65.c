#include "jiter_ttl65.h"

#include <string.h>

static void clear_report(JiterTtl65Report* report) {
    if (report != NULL) {
        memset(report, 0, sizeof(*report));
    }
}

static uint16_t read_be16(const uint8_t* p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_be32(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

uint16_t jiter_ttl65_compute_ipv4_checksum(
    const uint8_t* hdr,
    size_t ihl_bytes
) {
    if (hdr == NULL ||
        ihl_bytes < 20u ||
        ihl_bytes > 60u ||
        (ihl_bytes % 4u) != 0u) {
        return 0xFFFFu;
    }

    uint32_t sum = 0u;
    for (size_t i = 0u; i < ihl_bytes; i += 2u) {
        sum += ((uint32_t)hdr[i] << 8) | (uint32_t)hdr[i + 1u];
    }

    while ((sum >> 16) != 0u) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }

    return (uint16_t)(~sum & 0xFFFFu);
}

/*
 * A zero IPv6 Payload Length with Next Header = Hop-by-Hop must be examined
 * as an extension-header chain. The Jumbo Payload option is type 0xC2 and
 * carries a four-byte value greater than 65535. This inspector detects that
 * case and rejects it as unsupported; it never attempts to process the
 * jumbogram payload.
 */
static JiterTtl65Status inspect_zero_length_hop_by_hop(
    const uint8_t* pkt,
    size_t len
) {
    if (len < 48u) {
        return JITER_TTL65_ERR_EXTENSION_HEADER;
    }

    const size_t extension_bytes = ((size_t)pkt[41] + 1u) * 8u;
    if (extension_bytes > (len - 40u)) {
        return JITER_TTL65_ERR_EXTENSION_HEADER;
    }

    const size_t extension_end = 40u + extension_bytes;
    size_t offset = 42u;
    int jumbo_option_found = 0;

    while (offset < extension_end) {
        const uint8_t option_type = pkt[offset++];

        /* Pad1 is a single-byte option with no length field. */
        if (option_type == 0u) {
            continue;
        }

        if (offset >= extension_end) {
            return JITER_TTL65_ERR_EXTENSION_HEADER;
        }

        const uint8_t option_length = pkt[offset++];
        if ((size_t)option_length > (extension_end - offset)) {
            return JITER_TTL65_ERR_EXTENSION_HEADER;
        }

        if (option_type == 0xC2u) {
            if (option_length != 4u) {
                return JITER_TTL65_ERR_EXTENSION_HEADER;
            }

            const uint32_t jumbo_payload_length = read_be32(pkt + offset);
            if (jumbo_payload_length <= 65535u) {
                return JITER_TTL65_ERR_EXTENSION_HEADER;
            }

            jumbo_option_found = 1;
        }

        offset += (size_t)option_length;
    }

    return jumbo_option_found
        ? JITER_TTL65_ERR_JUMBOGRAM_UNSUPPORTED
        : JITER_TTL65_ERR_EXTENSION_HEADER;
}

JiterTtl65Status jiter_ttl65_validate_ipv4(
    const uint8_t* pkt,
    size_t len,
    JiterTtl65Report* out_report
) {
    clear_report(out_report);

    if (pkt == NULL) {
        return JITER_TTL65_ERR_NULL;
    }
    if (len < 20u) {
        return JITER_TTL65_ERR_SHORT;
    }

    const uint8_t version = (uint8_t)(pkt[0] >> 4);
    if (version != 4u) {
        return JITER_TTL65_ERR_VERSION;
    }

    const size_t ihl_bytes = (size_t)(pkt[0] & 0x0Fu) * 4u;
    if (ihl_bytes < 20u || ihl_bytes > 60u || ihl_bytes > len) {
        return JITER_TTL65_ERR_HEADER_LEN;
    }

    const uint16_t total_len = read_be16(pkt + 2u);
    if ((size_t)total_len < ihl_bytes || (size_t)total_len > len) {
        return JITER_TTL65_ERR_TOTAL_LEN;
    }

    const uint16_t computed_checksum =
        jiter_ttl65_compute_ipv4_checksum(pkt, ihl_bytes);
    if (computed_checksum != 0u) {
        return JITER_TTL65_ERR_CHECKSUM;
    }

    if (out_report != NULL) {
        out_report->ip_version = 4u;
        out_report->observed_hop_ttl = pkt[8];
        out_report->header_bytes = (uint16_t)ihl_bytes;
        out_report->wire_packet_bytes = (uint32_t)total_len;
        out_report->ipv4_checksum = read_be16(pkt + 10u);
    }

    return JITER_TTL65_OK;
}

JiterTtl65Status jiter_ttl65_validate_ipv6(
    const uint8_t* pkt,
    size_t len,
    JiterTtl65Report* out_report
) {
    clear_report(out_report);

    if (pkt == NULL) {
        return JITER_TTL65_ERR_NULL;
    }
    if (len < 40u) {
        return JITER_TTL65_ERR_SHORT;
    }

    const uint8_t version = (uint8_t)(pkt[0] >> 4);
    if (version != 6u) {
        return JITER_TTL65_ERR_VERSION;
    }

    const uint16_t payload_len = read_be16(pkt + 4u);

    if (payload_len == 0u && pkt[6] == 0u) {
        return inspect_zero_length_hop_by_hop(pkt, len);
    }

    const uint32_t wire_bytes = 40u + (uint32_t)payload_len;
    if ((size_t)wire_bytes > len) {
        return JITER_TTL65_ERR_PAYLOAD_LEN;
    }

    if (out_report != NULL) {
        out_report->ip_version = 6u;
        out_report->observed_hop_ttl = pkt[7];
        out_report->header_bytes = 40u;
        out_report->wire_packet_bytes = wire_bytes;
        out_report->ipv4_checksum = 0u;
    }

    return JITER_TTL65_OK;
}

JiterTtl65Status jiter_ttl65_inspect(
    const uint8_t* pkt,
    size_t len,
    uint8_t enabled,
    JiterTtl65Report* out_report
) {
    /* OFF is intentionally checked before pkt or len. */
    if (enabled == 0u) {
        clear_report(out_report);
        return JITER_TTL65_SKIPPED_OFF;
    }

    clear_report(out_report);

    if (pkt == NULL) {
        return JITER_TTL65_ERR_NULL;
    }
    if (len == 0u) {
        return JITER_TTL65_ERR_SHORT;
    }

    const uint8_t version = (uint8_t)(pkt[0] >> 4);
    if (version == 4u) {
        return jiter_ttl65_validate_ipv4(pkt, len, out_report);
    }
    if (version == 6u) {
        return jiter_ttl65_validate_ipv6(pkt, len, out_report);
    }

    return JITER_TTL65_ERR_VERSION;
}
