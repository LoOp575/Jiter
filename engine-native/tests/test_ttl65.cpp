#include "jiter_ttl65.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #condition); \
        std::abort(); \
    } \
} while (0)

static uint16_t make_ipv4_checksum(const uint8_t* hdr, size_t ihl_bytes) {
    uint32_t sum = 0u;

    for (size_t i = 0u; i < ihl_bytes; i += 2u) {
        const uint16_t word = (i == 10u)
            ? 0u
            : static_cast<uint16_t>(
                (static_cast<uint16_t>(hdr[i]) << 8) |
                static_cast<uint16_t>(hdr[i + 1u]));
        sum += word;
    }

    while ((sum >> 16) != 0u) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }

    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

static std::vector<uint8_t> make_ipv4_packet(
    size_t ihl_bytes,
    uint8_t ttl,
    size_t payload_bytes
) {
    const size_t total_len = ihl_bytes + payload_bytes;
    std::vector<uint8_t> pkt(total_len, 0xABu);

    pkt[0] = static_cast<uint8_t>((4u << 4) | (ihl_bytes / 4u));
    pkt[1] = 0x00u;
    pkt[2] = static_cast<uint8_t>((total_len >> 8) & 0xFFu);
    pkt[3] = static_cast<uint8_t>(total_len & 0xFFu);
    pkt[4] = 0x1Cu;
    pkt[5] = 0x46u;
    pkt[6] = 0x40u;
    pkt[7] = 0x00u;
    pkt[8] = ttl;
    pkt[9] = 6u;
    pkt[10] = 0u;
    pkt[11] = 0u;
    pkt[12] = 192u;
    pkt[13] = 168u;
    pkt[14] = 1u;
    pkt[15] = 10u;
    pkt[16] = 1u;
    pkt[17] = 1u;
    pkt[18] = 1u;
    pkt[19] = 1u;

    const uint16_t checksum = make_ipv4_checksum(pkt.data(), ihl_bytes);
    pkt[10] = static_cast<uint8_t>(checksum >> 8);
    pkt[11] = static_cast<uint8_t>(checksum & 0xFFu);
    return pkt;
}

static void check_unchanged(
    const std::vector<uint8_t>& packet,
    const std::vector<uint8_t>& snapshot
) {
    CHECK(packet.size() == snapshot.size());
    CHECK(std::memcmp(packet.data(), snapshot.data(), packet.size()) == 0);
}

static void test_off_and_null_contract() {
    JiterTtl65Report report{};
    report.ip_version = 99u;

    CHECK(jiter_ttl65_inspect(nullptr, 0u, 0u, &report) ==
          JITER_TTL65_SKIPPED_OFF);
    CHECK(report.ip_version == 0u);
    CHECK(jiter_ttl65_inspect(nullptr, 0u, 1u, &report) ==
          JITER_TTL65_ERR_NULL);
    CHECK(jiter_ttl65_inspect(nullptr, 0u, 1u, nullptr) ==
          JITER_TTL65_ERR_NULL);

    auto packet = make_ipv4_packet(20u, 64u, 8u);
    const auto snapshot = packet;
    CHECK(jiter_ttl65_inspect(packet.data(), packet.size(), 0u, &report) ==
          JITER_TTL65_SKIPPED_OFF);
    check_unchanged(packet, snapshot);
}

static void test_ipv4_valid_ihl_checksum_and_read_only() {
    const size_t ihl_values[] = {20u, 24u, 40u, 60u};
    const uint8_t ttl_values[] = {1u, 64u, 65u, 255u};

    for (const size_t ihl : ihl_values) {
        for (const uint8_t ttl : ttl_values) {
            auto packet = make_ipv4_packet(ihl, ttl, 16u);
            const auto snapshot = packet;
            JiterTtl65Report report{};

            CHECK(jiter_ttl65_inspect(
                packet.data(), packet.size(), 1u, &report) == JITER_TTL65_OK);
            CHECK(report.ip_version == 4u);
            CHECK(report.observed_hop_ttl == ttl);
            CHECK(report.header_bytes == ihl);
            CHECK(report.wire_packet_bytes == packet.size());
            CHECK(report.ipv4_checksum ==
                  static_cast<uint16_t>(
                      (static_cast<uint16_t>(packet[10]) << 8) | packet[11]));
            CHECK(jiter_ttl65_compute_ipv4_checksum(packet.data(), ihl) == 0u);
            check_unchanged(packet, snapshot);

            auto corrupt_ttl = packet;
            corrupt_ttl[8] ^= 0x01u;
            const auto corrupt_ttl_snapshot = corrupt_ttl;
            CHECK(jiter_ttl65_inspect(
                corrupt_ttl.data(), corrupt_ttl.size(), 1u, &report) ==
                JITER_TTL65_ERR_CHECKSUM);
            check_unchanged(corrupt_ttl, corrupt_ttl_snapshot);

            auto corrupt_checksum = packet;
            corrupt_checksum[11] ^= 0x80u;
            const auto corrupt_checksum_snapshot = corrupt_checksum;
            CHECK(jiter_ttl65_inspect(
                corrupt_checksum.data(), corrupt_checksum.size(), 1u, &report) ==
                JITER_TTL65_ERR_CHECKSUM);
            check_unchanged(corrupt_checksum, corrupt_checksum_snapshot);
        }
    }
}

static void test_ipv4_malformed_lengths_and_versions() {
    JiterTtl65Report report{};

    auto short_packet = make_ipv4_packet(20u, 64u, 0u);
    const auto short_snapshot = short_packet;
    CHECK(jiter_ttl65_inspect(
        short_packet.data(), 19u, 1u, &report) == JITER_TTL65_ERR_SHORT);
    check_unchanged(short_packet, short_snapshot);

    auto bad_ihl = make_ipv4_packet(20u, 64u, 0u);
    bad_ihl[0] = 0x44u;
    const auto bad_ihl_snapshot = bad_ihl;
    CHECK(jiter_ttl65_inspect(
        bad_ihl.data(), bad_ihl.size(), 1u, &report) ==
        JITER_TTL65_ERR_HEADER_LEN);
    check_unchanged(bad_ihl, bad_ihl_snapshot);

    auto truncated_header = make_ipv4_packet(20u, 64u, 0u);
    truncated_header[0] = 0x4Fu;
    const auto truncated_snapshot = truncated_header;
    CHECK(jiter_ttl65_inspect(
        truncated_header.data(), 59u, 1u, &report) ==
        JITER_TTL65_ERR_HEADER_LEN);
    check_unchanged(truncated_header, truncated_snapshot);

    auto bad_total = make_ipv4_packet(20u, 64u, 0u);
    bad_total[2] = 0u;
    bad_total[3] = 19u;
    const auto bad_total_snapshot = bad_total;
    CHECK(jiter_ttl65_inspect(
        bad_total.data(), bad_total.size(), 1u, &report) ==
        JITER_TTL65_ERR_TOTAL_LEN);
    check_unchanged(bad_total, bad_total_snapshot);

    auto oversized_total = make_ipv4_packet(20u, 64u, 0u);
    oversized_total[2] = 0u;
    oversized_total[3] = 21u;
    const auto oversized_snapshot = oversized_total;
    CHECK(jiter_ttl65_inspect(
        oversized_total.data(), oversized_total.size(), 1u, &report) ==
        JITER_TTL65_ERR_TOTAL_LEN);
    check_unchanged(oversized_total, oversized_snapshot);

    auto unknown_version = make_ipv4_packet(20u, 64u, 0u);
    unknown_version[0] = 0x55u;
    const auto unknown_snapshot = unknown_version;
    CHECK(jiter_ttl65_inspect(
        unknown_version.data(), unknown_version.size(), 1u, &report) ==
        JITER_TTL65_ERR_VERSION);
    check_unchanged(unknown_version, unknown_snapshot);

    CHECK(jiter_ttl65_compute_ipv4_checksum(nullptr, 20u) == 0xFFFFu);
    CHECK(jiter_ttl65_compute_ipv4_checksum(unknown_version.data(), 19u) ==
          0xFFFFu);
}

static void test_ipv4_trailing_bytes() {
    auto packet = make_ipv4_packet(20u, 65u, 10u);
    const uint32_t wire_len = static_cast<uint32_t>(packet.size());
    packet.insert(packet.end(), {0xDEu, 0xADu, 0xBEu, 0xEFu});
    const auto snapshot = packet;

    JiterTtl65Report report{};
    CHECK(jiter_ttl65_inspect(
        packet.data(), packet.size(), 1u, &report) == JITER_TTL65_OK);
    CHECK(report.wire_packet_bytes == wire_len);
    check_unchanged(packet, snapshot);
}

static void test_ipv6_payload_boundaries_and_read_only() {
    JiterTtl65Report report{};

    std::vector<uint8_t> packet(52u, 0xCCu);
    packet[0] = 0x60u;
    packet[4] = 0x00u;
    packet[5] = 0x0Cu;
    packet[6] = 17u;
    packet[7] = 65u;
    const auto snapshot = packet;

    CHECK(jiter_ttl65_inspect(
        packet.data(), packet.size(), 1u, &report) == JITER_TTL65_OK);
    CHECK(report.ip_version == 6u);
    CHECK(report.observed_hop_ttl == 65u);
    CHECK(report.header_bytes == 40u);
    CHECK(report.wire_packet_bytes == 52u);
    check_unchanged(packet, snapshot);

    CHECK(jiter_ttl65_inspect(
        packet.data(), 51u, 1u, &report) == JITER_TTL65_ERR_PAYLOAD_LEN);
    check_unchanged(packet, snapshot);

    std::vector<uint8_t> no_payload(40u, 0u);
    no_payload[0] = 0x60u;
    no_payload[6] = 59u;
    no_payload[7] = 64u;
    const auto no_payload_snapshot = no_payload;
    CHECK(jiter_ttl65_inspect(
        no_payload.data(), no_payload.size(), 1u, &report) == JITER_TTL65_OK);
    CHECK(report.wire_packet_bytes == 40u);
    check_unchanged(no_payload, no_payload_snapshot);

    std::vector<uint8_t> max_payload(65575u, 0u);
    max_payload[0] = 0x60u;
    max_payload[4] = 0xFFu;
    max_payload[5] = 0xFFu;
    max_payload[6] = 59u;
    max_payload[7] = 32u;
    const auto max_payload_snapshot = max_payload;
    CHECK(jiter_ttl65_inspect(
        max_payload.data(), max_payload.size(), 1u, &report) == JITER_TTL65_OK);
    CHECK(report.wire_packet_bytes == 65575u);
    check_unchanged(max_payload, max_payload_snapshot);
}

static void test_ipv6_jumbogram_option_detection() {
    JiterTtl65Report report{};

    std::vector<uint8_t> jumbo(48u, 0u);
    jumbo[0] = 0x60u;
    jumbo[4] = 0u;
    jumbo[5] = 0u;
    jumbo[6] = 0u;       // Hop-by-Hop Options
    jumbo[7] = 64u;
    jumbo[40] = 59u;     // Following header: No Next Header
    jumbo[41] = 0u;      // Hop-by-Hop header length: 8 bytes
    jumbo[42] = 0xC2u;   // Jumbo Payload option
    jumbo[43] = 4u;      // Option data length
    jumbo[44] = 0u;
    jumbo[45] = 1u;
    jumbo[46] = 0u;
    jumbo[47] = 0u;      // Jumbo Payload Length: 65536
    const auto jumbo_snapshot = jumbo;

    CHECK(jiter_ttl65_inspect(
        jumbo.data(), jumbo.size(), 1u, &report) ==
        JITER_TTL65_ERR_JUMBOGRAM_UNSUPPORTED);
    check_unchanged(jumbo, jumbo_snapshot);

    auto malformed = jumbo;
    malformed[43] = 3u;  // Jumbo option must carry exactly four data bytes.
    const auto malformed_snapshot = malformed;
    CHECK(jiter_ttl65_inspect(
        malformed.data(), malformed.size(), 1u, &report) ==
        JITER_TTL65_ERR_EXTENSION_HEADER);
    check_unchanged(malformed, malformed_snapshot);

    auto truncated = jumbo;
    truncated[41] = 1u;  // Claims a 16-byte extension header, only 8 are present.
    const auto truncated_snapshot = truncated;
    CHECK(jiter_ttl65_inspect(
        truncated.data(), truncated.size(), 1u, &report) ==
        JITER_TTL65_ERR_EXTENSION_HEADER);
    check_unchanged(truncated, truncated_snapshot);
}

int main() {
    test_off_and_null_contract();
    test_ipv4_valid_ihl_checksum_and_read_only();
    test_ipv4_malformed_lengths_and_versions();
    test_ipv4_trailing_bytes();
    test_ipv6_payload_boundaries_and_read_only();
    test_ipv6_jumbogram_option_detection();

    std::puts("ALL TTL65 READ-ONLY INSPECTOR TESTS PASSED");
    return 0;
}
