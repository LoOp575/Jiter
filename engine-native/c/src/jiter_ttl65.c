#include "jiter_ttl65.h"

#include <string.h>

static uint16_t read_be16(const uint8_t* p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static void reset_report(JiterTtl65Report* report) {
    memset(report, 0, sizeof(*report));
    report->status = JITER_TTL65_OK;
    report->checksum_valid = JITER_TTL65_CHECKSUM_NOT_EVALUATED;
}

static JiterTtl65Status finish(
    JiterTtl65Report* report,
    JiterTtl65Status status) {
    report->status = status;
    return status;
}

/* Validate the IPv4 header checksum independently of the packet parser. */
static int ipv4_checksum_valid(const uint8_t* header, size_t header_len) {
    uint32_t sum = 0u;
    size_t i = 0u;

    for (; i + 1u < header_len; i += 2u) {
        sum += (uint32_t)(((uint16_t)header[i] << 8) | (uint16_t)header[i + 1u]);
    }
    if (i < header_len) {
        sum += (uint32_t)((uint16_t)header[i] << 8);
    }
    while ((sum >> 16) != 0u) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (uint16_t)sum == 0xFFFFu;
}

JiterTtl65Status jiter_ttl65_inspect_ipv4(
    const uint8_t* raw,
    size_t len,
    JiterTtl65Report* out_report) {
    size_t header_len;
    uint16_t total_len;

    if (out_report == NULL) {
        return JITER_TTL65_ERR_ARG;
    }
    reset_report(out_report);
    out_report->ip_version = 4u;

    if (raw == NULL || len < 20u) {
        return finish(out_report, JITER_TTL65_ERR_BOUNDS);
    }
    if ((uint8_t)(raw[0] >> 4) != 4u) {
        return finish(out_report, JITER_TTL65_ERR_VERSION);
    }

    header_len = (size_t)(raw[0] & 0x0Fu) * 4u;
    if (header_len < 20u) {
        return finish(out_report, JITER_TTL65_ERR_IHL);
    }
    if (header_len > len) {
        return finish(out_report, JITER_TTL65_ERR_BOUNDS);
    }

    out_report->header_len = (uint16_t)header_len;
    out_report->ttl_or_hop_limit = raw[8];
    out_report->ttl65_match = raw[8] == 65u ? 1u : 0u;

    total_len = read_be16(raw + 2);
    out_report->total_len = total_len;
    if ((size_t)total_len < header_len) {
        return finish(out_report, JITER_TTL65_ERR_LENGTH);
    }
    if ((size_t)total_len > len) {
        return finish(out_report, JITER_TTL65_ERR_BOUNDS);
    }

    out_report->payload_len = (uint32_t)((size_t)total_len - header_len);
    out_report->trailing_bytes = len - (size_t)total_len;

    if (!ipv4_checksum_valid(raw, header_len)) {
        out_report->checksum_valid = JITER_TTL65_CHECKSUM_INVALID;
        return finish(out_report, JITER_TTL65_ERR_CHECKSUM);
    }

    out_report->checksum_valid = JITER_TTL65_CHECKSUM_VALID;
    return finish(out_report, JITER_TTL65_OK);
}

JiterTtl65Status jiter_ttl65_inspect_ipv6(
    const uint8_t* raw,
    size_t len,
    JiterTtl65Report* out_report) {
    uint16_t payload_len;
    size_t total_len;

    if (out_report == NULL) {
        return JITER_TTL65_ERR_ARG;
    }
    reset_report(out_report);
    out_report->ip_version = 6u;

    if (raw == NULL || len < 40u) {
        return finish(out_report, JITER_TTL65_ERR_BOUNDS);
    }
    if ((uint8_t)(raw[0] >> 4) != 6u) {
        return finish(out_report, JITER_TTL65_ERR_VERSION);
    }

    payload_len = read_be16(raw + 4);
    total_len = 40u + (size_t)payload_len;
    out_report->header_len = 40u;
    out_report->total_len = (uint32_t)total_len;
    out_report->payload_len = payload_len;
    out_report->ttl_or_hop_limit = raw[7];
    out_report->ttl65_match = raw[7] == 65u ? 1u : 0u;

    if (total_len > len) {
        return finish(out_report, JITER_TTL65_ERR_BOUNDS);
    }
    out_report->trailing_bytes = len - total_len;

    /* Zero payload length is rejected: jumbograms are outside this validator. */
    if (payload_len == 0u) {
        return finish(out_report, JITER_TTL65_ERR_JUMBO);
    }

    /* IPv6 has no IPv4-style header checksum. */
    out_report->checksum_valid = JITER_TTL65_CHECKSUM_NOT_EVALUATED;
    return finish(out_report, JITER_TTL65_OK);
}

JiterTtl65Status jiter_ttl65_inspect(
    const uint8_t* raw,
    size_t len,
    uint8_t enabled,
    JiterTtl65Report* out_report) {
    uint8_t version;

    if (out_report == NULL) {
        return JITER_TTL65_ERR_ARG;
    }
    reset_report(out_report);

    /* Disabled mode is deliberately handled before packet validation. */
    if (enabled == 0u) {
        return finish(out_report, JITER_TTL65_SKIPPED_OFF);
    }
    if (raw == NULL || len == 0u) {
        return finish(out_report, JITER_TTL65_ERR_BOUNDS);
    }

    version = (uint8_t)(raw[0] >> 4);
    out_report->ip_version = version;
    if (version == 4u) {
        return jiter_ttl65_inspect_ipv4(raw, len, out_report);
    }
    if (version == 6u) {
        return jiter_ttl65_inspect_ipv6(raw, len, out_report);
    }
    return finish(out_report, JITER_TTL65_ERR_VERSION);
}
