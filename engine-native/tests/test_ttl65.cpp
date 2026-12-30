#include <cassert>
#include <cstdint>
#include <cstdio>
#include <vector>

#include "jiter_ttl65.h"

static void write_be16(std::vector<uint8_t>& packet, size_t offset, uint16_t value) {
    packet[offset] = static_cast<uint8_t>((value >> 8) & 0xFFu);
    packet[offset + 1] = static_cast<uint8_t>(value & 0xFFu);
}

static uint16_t make_ipv4_checksum(const std::vector<uint8_t>& packet, size_t header_len) {
    uint32_t sum = 0u;
    size_t i = 0u;
    for (; i + 1u < header_len; i += 2u) {
        sum += (uint32_t)(((uint16_t)packet[i] << 8) | (uint16_t)packet[i + 1u]);
    }
    if (i < header_len) {
        sum += (uint32_t)((uint16_t)packet[i] << 8);
    }
    while ((sum >> 16) != 0u) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

static std::vector<uint8_t> make_ipv4(
    size_t ihl_words = 5u,
    uint8_t ttl = 65u,
    size_t ip_payload = 8u,
    size_t trailing = 0u) {
    const size_t header_len = ihl_words * 4u;
    const size_t total_len = header_len + ip_payload;
    std::vector<uint8_t> packet(total_len + trailing, 0u);

    packet[0] = static_cast<uint8_t>((4u << 4) | ihl_words);
    write_be16(packet, 2u, static_cast<uint16_t>(total_len));
    packet[8] = ttl;
    packet[9] = 17u; // UDP; transport contents are irrelevant to this validator
    packet[12] = 10u;
    packet[13] = 77u;
    packet[15] = 2u;
    packet[16] = 1u;
    packet[17] = 1u;
    packet[18] = 1u;
    packet[19] = 1u;

    for (size_t i = 20u; i < header_len; ++i) {
        packet[i] = static_cast<uint8_t>(0xA0u + i);
    }
    for (size_t i = header_len; i < total_len; ++i) {
        packet[i] = static_cast<uint8_t>(i * 3u);
    }
    for (size_t i = total_len; i < packet.size(); ++i) {
        packet[i] = 0xEEu;
    }

    packet[10] = 0u;
    packet[11] = 0u;
    write_be16(packet, 10u, make_ipv4_checksum(packet, header_len));
    return packet;
}

static std::vector<uint8_t> make_ipv6(
    uint16_t payload_len,
    uint8_t hop_limit = 65u,
    size_t trailing = 0u) {
    const size_t total_len = 40u + static_cast<size_t>(payload_len);
    std::vector<uint8_t> packet(total_len + trailing, 0u);

    packet[0] = 0x60u;
    write_be16(packet, 4u, payload_len);
    packet[6] = 17u;
    packet[7] = hop_limit;
    for (size_t i = 40u; i < total_len; ++i) {
        packet[i] = static_cast<uint8_t>(i * 5u);
    }
    for (size_t i = total_len; i < packet.size(); ++i) {
        packet[i] = 0xDDu;
    }
    return packet;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static std::vector<uint8_t> from_hex(const char* hex) {
    std::vector<uint8_t> packet;
    for (size_t i = 0u; hex[i] != '\0'; i += 2u) {
        const int high = hex_nibble(hex[i]);
        const int low = hex_nibble(hex[i + 1u]);
        assert(high >= 0 && low >= 0);
        packet.push_back(static_cast<uint8_t>((high << 4) | low));
    }
    return packet;
}

static JiterTtl65Status inspect_read_only(
    const std::vector<uint8_t>& packet,
    uint8_t enabled,
    JiterTtl65Report* report) {
    const std::vector<uint8_t> before = packet;
    const JiterTtl65Status status =
        jiter_ttl65_inspect(packet.data(), packet.size(), enabled, report);
    assert(packet == before);
    assert(report->status == status);
    return status;
}

static void test_off_and_arguments() {
    auto packet = make_ipv4();
    JiterTtl65Report report{};

    assert(inspect_read_only(packet, 0u, &report) == JITER_TTL65_SKIPPED_OFF);
    assert(report.ip_version == 0u);
    assert(jiter_ttl65_inspect(nullptr, 0u, 0u, &report) == JITER_TTL65_SKIPPED_OFF);
    assert(jiter_ttl65_inspect(nullptr, 0u, 1u, &report) == JITER_TTL65_ERR_BOUNDS);
    assert(jiter_ttl65_inspect(packet.data(), packet.size(), 1u, nullptr) ==
           JITER_TTL65_ERR_ARG);
}

static void test_ipv4_valid_ihl_and_ttl() {
    const size_t ihl_values[] = {5u, 6u, 15u};
    for (size_t words : ihl_values) {
        auto packet = make_ipv4(words);
        JiterTtl65Report report{};
        assert(inspect_read_only(packet, 1u, &report) == JITER_TTL65_OK);
        assert(report.ip_version == 4u);
        assert(report.header_len == words * 4u);
        assert(report.total_len == words * 4u + 8u);
        assert(report.payload_len == 8u);
        assert(report.ttl_or_hop_limit == 65u);
        assert(report.ttl65_match == 1u);
        assert(report.checksum_valid == JITER_TTL65_CHECKSUM_VALID);
        assert(report.trailing_bytes == 0u);
    }

    auto other_ttl = make_ipv4(5u, 64u);
    JiterTtl65Report report{};
    assert(inspect_read_only(other_ttl, 1u, &report) == JITER_TTL65_OK);
    assert(report.ttl65_match == 0u);
}

static void test_ipv4_errors_and_trailing_bytes() {
    JiterTtl65Report report{};

    auto truncated = make_ipv4();
    truncated.resize(10u);
    assert(inspect_read_only(truncated, 1u, &report) == JITER_TTL65_ERR_BOUNDS);

    auto bad_checksum = make_ipv4();
    bad_checksum[10] ^= 0x01u;
    assert(inspect_read_only(bad_checksum, 1u, &report) == JITER_TTL65_ERR_CHECKSUM);
    assert(report.checksum_valid == JITER_TTL65_CHECKSUM_INVALID);

    auto bad_ihl = make_ipv4();
    bad_ihl[0] = 0x44u;
    assert(inspect_read_only(bad_ihl, 1u, &report) == JITER_TTL65_ERR_IHL);

    auto long_ihl = make_ipv4();
    long_ihl[0] = 0x4Fu;
    assert(inspect_read_only(long_ihl, 1u, &report) == JITER_TTL65_ERR_BOUNDS);

    auto too_long = make_ipv4();
    write_be16(too_long, 2u, static_cast<uint16_t>(too_long.size() + 1u));
    assert(inspect_read_only(too_long, 1u, &report) == JITER_TTL65_ERR_BOUNDS);

    auto too_short = make_ipv4();
    write_be16(too_short, 2u, 19u);
    assert(inspect_read_only(too_short, 1u, &report) == JITER_TTL65_ERR_LENGTH);

    auto trailing = make_ipv4(5u, 65u, 8u, 3u);
    assert(inspect_read_only(trailing, 1u, &report) == JITER_TTL65_OK);
    assert(report.trailing_bytes == 3u);
    assert(report.payload_len == 8u);

    std::vector<uint8_t> bad_version(40u, 0u);
    bad_version[0] = 0x50u;
    assert(inspect_read_only(bad_version, 1u, &report) == JITER_TTL65_ERR_VERSION);
}

static void test_ipv6_validation() {
    JiterTtl65Report report{};

    auto packet = make_ipv6(8u);
    assert(inspect_read_only(packet, 1u, &report) == JITER_TTL65_OK);
    assert(report.ip_version == 6u);
    assert(report.header_len == 40u);
    assert(report.total_len == 48u);
    assert(report.payload_len == 8u);
    assert(report.ttl_or_hop_limit == 65u);
    assert(report.ttl65_match == 1u);
    assert(report.checksum_valid == JITER_TTL65_CHECKSUM_NOT_EVALUATED);

    auto other_hop = make_ipv6(8u, 64u);
    assert(inspect_read_only(other_hop, 1u, &report) == JITER_TTL65_OK);
    assert(report.ttl65_match == 0u);

    auto trailing = make_ipv6(8u, 65u, 3u);
    assert(inspect_read_only(trailing, 1u, &report) == JITER_TTL65_OK);
    assert(report.trailing_bytes == 3u);

    std::vector<uint8_t> short_header(20u, 0u);
    short_header[0] = 0x60u;
    assert(inspect_read_only(short_header, 1u, &report) == JITER_TTL65_ERR_BOUNDS);

    auto truncated_payload = make_ipv6(8u);
    truncated_payload.resize(45u);
    assert(inspect_read_only(truncated_payload, 1u, &report) == JITER_TTL65_ERR_BOUNDS);

    auto jumbogram = make_ipv6(0u);
    assert(inspect_read_only(jumbogram, 1u, &report) == JITER_TTL65_ERR_JUMBO);
    assert(report.total_len == 40u);

    std::vector<uint8_t> bad_version(40u, 0u);
    bad_version[0] = 0x50u;
    assert(inspect_read_only(bad_version, 1u, &report) == JITER_TTL65_ERR_VERSION);
}

static void test_dialog_sample_packets() {
    JiterTtl65Report report{};

    auto ipv4 = from_hex("4500001c0000000041116d810a4d000201010101c738003500080000");
    assert(ipv4.size() == 28u);
    assert(inspect_read_only(ipv4, 1u, &report) == JITER_TTL65_OK);
    assert(report.ip_version == 4u);
    assert(report.ttl_or_hop_limit == 65u);
    assert(report.checksum_valid == JITER_TTL65_CHECKSUM_VALID);

    auto ipv6 = from_hex(
        "600000000008114120010db800000000000000000000000120010db80000000000000000000000020001020304050607");
    assert(ipv6.size() == 48u);
    assert(inspect_read_only(ipv6, 1u, &report) == JITER_TTL65_OK);
    assert(report.ip_version == 6u);
    assert(report.ttl_or_hop_limit == 65u);
    assert(report.payload_len == 8u);
}

int main() {
    test_off_and_arguments();
    test_ipv4_valid_ihl_and_ttl();
    test_ipv4_errors_and_trailing_bytes();
    test_ipv6_validation();
    test_dialog_sample_packets();
    std::puts("ALL TTL65 READ-ONLY VALIDATOR TESTS PASSED!");
    return 0;
}
