#include "../entropy.hpp"

#include <cmath>
#include <iostream>
#include <numeric>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

int failures = 0;

void expect(bool cond, const std::string &msg) {
	if (!cond) {
		std::cerr << "FAIL: " << msg << "\n";
		++failures;
	}
}

void expect_near(double actual, double expected, double eps, const std::string &msg) {
	if (std::fabs(actual - expected) > eps) {
		std::cerr << "FAIL: " << msg << " (expected " << expected << ", got " << actual << ")\n";
		++failures;
	}
}

void test_shannon_entropy() {
	std::vector<uint8_t> empty;
	expect_near(entropy::shannon_entropy(empty), 0.0, 1e-12, "empty buffer has 0 entropy");

	std::vector<uint8_t> zeros(1024, 0);
	expect_near(entropy::shannon_entropy(zeros), 0.0, 1e-12, "constant buffer has 0 entropy");

	std::vector<uint8_t> two_vals(1000);
	for (size_t i = 0; i < two_vals.size(); ++i) {
		two_vals[i] = static_cast<uint8_t>(i % 2);
	}
	expect_near(entropy::shannon_entropy(two_vals), 1.0, 1e-12, "50/50 binary has 1.0 bit/byte");

	std::vector<uint8_t> uniform(256);
	std::iota(uniform.begin(), uniform.end(), 0);
	expect_near(entropy::shannon_entropy(uniform), 8.0, 1e-12, "256 unique bytes have 8.0 bits/byte");
}

void test_classification() {
	expect(entropy::classify_entropy(0.0) == entropy::Classification::Plaintext, "0.0 -> plaintext");
	expect(entropy::classify_entropy(5.49) == entropy::Classification::Plaintext, "5.49 -> plaintext");
	expect(entropy::classify_entropy(5.5) == entropy::Classification::Structured, "5.5 -> structured");
	expect(entropy::classify_entropy(6.99) == entropy::Classification::Structured, "6.99 -> structured");
	expect(entropy::classify_entropy(7.0) == entropy::Classification::CompressedOrEncrypted, "7.0 -> compressed / encrypted");
	expect(entropy::classify_entropy(8.0) == entropy::Classification::CompressedOrEncrypted, "8.0 -> compressed / encrypted");
	expect(std::string(entropy::classification_label(entropy::Classification::CompressedOrEncrypted)) == "compressed / encrypted",
	       "classification label exact match");
}

void test_parse_size() {
	expect(entropy::parse_size("512") == 512, "parse 512");
	expect(entropy::parse_size("4K") == 4096, "parse 4K");
	expect(entropy::parse_size("4k") == 4096, "parse 4k");
	expect(entropy::parse_size("2KB") == 2048, "parse 2KB");
	expect(entropy::parse_size("1M") == 1024ULL * 1024ULL, "parse 1M");
	expect(entropy::parse_size("2mb") == 2ULL * 1024ULL * 1024ULL, "parse 2mb");

	for (const char *bad : {"", "0", "0K", "-5", "abc", "4X", "4K1"}) {
		bool threw = false;
		try {
			(void)entropy::parse_size(bad);
		} catch (const std::invalid_argument &) {
			threw = true;
		}
		expect(threw, std::string("parse_size rejects '") + bad + "'");
	}
}

void test_analyze_blocks_chunk_and_sliding() {
	std::vector<uint8_t> data(640, 0);
	// First 256 bytes: zeros (entropy 0); next 256 bytes: uniform 0..255 (entropy 8); tail 128 bytes: 'A' (entropy 0)
	for (size_t i = 0; i < 256; ++i) {
		data[256 + i] = static_cast<uint8_t>(i);
	}
	for (size_t i = 512; i < 640; ++i) {
		data[i] = 'A';
	}

	auto chunks = entropy::analyze_blocks(data, 256, 256);
	expect(chunks.size() == 3, "3 chunks for 640B / 256B");
	expect(chunks[0].offset == 0 && chunks[0].length == 256, "chunk 0 geometry");
	expect_near(chunks[0].entropy, 0.0, 1e-12, "chunk 0 entropy");
	expect(chunks[1].offset == 256 && chunks[1].length == 256, "chunk 1 geometry");
	expect_near(chunks[1].entropy, 8.0, 1e-12, "chunk 1 entropy");
	expect(chunks[2].offset == 512 && chunks[2].length == 128, "chunk 2 tail geometry");
	expect_near(chunks[2].entropy, 0.0, 1e-12, "chunk 2 entropy");

	// Overlapping sliding window (block=256, step=64): verify incremental counts match direct computation.
	auto windows = entropy::analyze_blocks(data, 256, 64);
	expect(windows.size() == 7, "sliding window count for 640B, block=256, step=64");
	for (const auto &w : windows) {
		const double direct = entropy::shannon_entropy(data.data() + w.offset, w.length);
		expect_near(w.entropy, direct, 1e-12, "sliding window matches direct entropy at offset " + std::to_string(w.offset));
	}
}

void test_sparkline_buckets_json() {
	std::vector<uint8_t> uniform(256);
	std::iota(uniform.begin(), uniform.end(), 0);
	auto stats = entropy::analyze_buffer("uniform.bin", uniform);
	expect(stats.unique_bytes == 256, "unique_bytes == 256");

	auto spark = entropy::build_sparkline(stats.counts, 64);
	expect(spark.size() == 64, "sparkline length 64");
	expect(spark == std::string(64, '@'), "uniform distribution gives flat max sparkline");

	auto buckets = entropy::build_histogram_buckets(stats.counts, stats.bytes, 8);
	expect(buckets.size() == 8, "8 histogram buckets");
	for (const auto &b : buckets) {
		expect(b.count == 32, "uniform bucket count 32");
		expect_near(b.percent, 12.5, 1e-9, "uniform bucket percent 12.5%");
	}

	expect(entropy::format_hex_offset(0x1a00) == "0x00001a00", "hex offset formatting");
	expect(entropy::escape_json("a\"b\\c\n") == "a\\\"b\\\\c\\n", "JSON string escaping");
}

} // namespace

int main() {
	test_shannon_entropy();
	test_classification();
	test_parse_size();
	test_analyze_blocks_chunk_and_sliding();
	test_sparkline_buckets_json();

	if (failures > 0) {
		std::cerr << failures << " unit test(s) failed\n";
		return 1;
	}
	std::cout << "unit tests: all passed\n";
	return 0;
}
