#ifndef ENTROPY_HPP
#define ENTROPY_HPP

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace entropy {

inline constexpr const char *VERSION = "1.1.0";

enum class Classification {
	Plaintext,
	Structured,
	CompressedOrEncrypted,
};

inline const char *classification_label(Classification cls) {
	switch (cls) {
	case Classification::Plaintext:
		return "plaintext";
	case Classification::Structured:
		return "structured";
	case Classification::CompressedOrEncrypted:
		return "compressed / encrypted";
	}
	return "plaintext";
}

inline Classification classify_entropy(double bits_per_byte) {
	if (bits_per_byte < 5.5) {
		return Classification::Plaintext;
	}
	if (bits_per_byte < 7.0) {
		return Classification::Structured;
	}
	return Classification::CompressedOrEncrypted;
}

inline double shannon_entropy_from_counts(const std::array<uint64_t, 256> &counts, size_t total) {
	if (total == 0) {
		return 0.0;
	}
	double entropy = 0.0;
	const double total_d = static_cast<double>(total);
	for (uint64_t count : counts) {
		if (count == 0) {
			continue;
		}
		const double p = static_cast<double>(count) / total_d;
		entropy -= p * std::log2(p);
	}
	if (entropy < 0.0) {
		return 0.0;
	}
	return entropy;
}

inline double shannon_entropy(const uint8_t *data, size_t len) {
	if (len == 0 || data == nullptr) {
		return 0.0;
	}
	std::array<uint64_t, 256> counts{};
	for (size_t i = 0; i < len; ++i) {
		counts[data[i]]++;
	}
	return shannon_entropy_from_counts(counts, len);
}

inline double shannon_entropy(const std::vector<uint8_t> &data) {
	return shannon_entropy(data.data(), data.size());
}

struct FileStats {
	std::string name;
	size_t bytes = 0;
	double entropy = 0.0;
	Classification classification = Classification::Plaintext;
	size_t unique_bytes = 0;
	std::array<uint64_t, 256> counts{};
};

inline FileStats analyze_buffer(const std::string &name, const std::vector<uint8_t> &data) {
	FileStats stats;
	stats.name = name;
	stats.bytes = data.size();
	for (uint8_t byte : data) {
		stats.counts[byte]++;
	}
	for (uint64_t c : stats.counts) {
		if (c > 0) {
			stats.unique_bytes++;
		}
	}
	stats.entropy = shannon_entropy_from_counts(stats.counts, stats.bytes);
	stats.classification = classify_entropy(stats.entropy);
	return stats;
}

struct BlockResult {
	size_t offset = 0;
	size_t length = 0;
	double entropy = 0.0;
	Classification classification = Classification::Plaintext;
};

inline std::vector<BlockResult> analyze_blocks(const std::vector<uint8_t> &data,
                                               size_t block_size,
                                               size_t step_size = 0) {
	if (block_size == 0) {
		throw std::invalid_argument("block size must be positive");
	}
	if (step_size == 0) {
		step_size = block_size;
	}
	std::vector<BlockResult> results;
	if (data.empty()) {
		return results;
	}

	if (step_size >= block_size) {
		for (size_t offset = 0; offset < data.size(); offset += step_size) {
			const size_t len = std::min(block_size, data.size() - offset);
			const double h = shannon_entropy(data.data() + offset, len);
			results.push_back({offset, len, h, classify_entropy(h)});
		}
		return results;
	}

	// Incremental O(N) sliding window for overlapping blocks (step_size < block_size).
	std::array<uint64_t, 256> counts{};
	size_t win_start = 0;
	size_t win_end = std::min(block_size, data.size());
	for (size_t i = win_start; i < win_end; ++i) {
		counts[data[i]]++;
	}

	while (true) {
		const size_t len = win_end - win_start;
		const double h = shannon_entropy_from_counts(counts, len);
		results.push_back({win_start, len, h, classify_entropy(h)});
		if (win_end >= data.size()) {
			break;
		}
		const size_t next_start = win_start + step_size;
		const size_t next_end = std::min(next_start + block_size, data.size());

		const size_t remove_end = std::min(next_start, win_end);
		for (size_t i = win_start; i < remove_end; ++i) {
			counts[data[i]]--;
		}
		const size_t add_start = std::max(win_end, next_start);
		for (size_t i = add_start; i < next_end; ++i) {
			counts[data[i]]++;
		}
		win_start = next_start;
		win_end = next_end;
	}
	return results;
}

inline size_t parse_size(const std::string &raw) {
	if (raw.empty()) {
		throw std::invalid_argument("empty size");
	}
	size_t idx = 0;
	while (idx < raw.size() && std::isdigit(static_cast<unsigned char>(raw[idx]))) {
		++idx;
	}
	if (idx == 0) {
		throw std::invalid_argument("invalid size '" + raw + "'");
	}

	uint64_t value = 0;
	for (size_t i = 0; i < idx; ++i) {
		const uint64_t digit = static_cast<uint64_t>(raw[i] - '0');
		if (value > (std::numeric_limits<uint64_t>::max() - digit) / 10) {
			throw std::invalid_argument("size overflow in '" + raw + "'");
		}
		value = value * 10 + digit;
	}

	std::string suffix = raw.substr(idx);
	for (char &ch : suffix) {
		ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
	}

	uint64_t multiplier = 1;
	if (suffix.empty() || suffix == "B") {
		multiplier = 1;
	} else if (suffix == "K" || suffix == "KB" || suffix == "KIB") {
		multiplier = 1024ULL;
	} else if (suffix == "M" || suffix == "MB" || suffix == "MIB") {
		multiplier = 1024ULL * 1024ULL;
	} else if (suffix == "G" || suffix == "GB" || suffix == "GIB") {
		multiplier = 1024ULL * 1024ULL * 1024ULL;
	} else {
		throw std::invalid_argument("invalid size suffix in '" + raw + "'");
	}

	if (value == 0) {
		throw std::invalid_argument("size must be positive");
	}
	if (value > std::numeric_limits<size_t>::max() / multiplier) {
		throw std::invalid_argument("size overflow in '" + raw + "'");
	}
	return static_cast<size_t>(value * multiplier);
}

inline bool is_pure_digits(const std::string &s) {
	if (s.empty()) {
		return false;
	}
	return std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isdigit(c) != 0; });
}

inline std::string format_hex_offset(size_t offset, int width = 8) {
	std::ostringstream oss;
	oss << "0x" << std::hex << std::nouppercase << std::setw(width) << std::setfill('0') << offset;
	return oss.str();
}

inline std::string build_sparkline(const std::array<uint64_t, 256> &counts, size_t bins = 64) {
	static constexpr const char *RAMP = " .:-=+*#%@";
	constexpr size_t ramp_levels = 9; // indices 1..9 for non-zero bins

	if (bins == 0 || 256 % bins != 0) {
		throw std::invalid_argument("bins must divide 256");
	}
	const size_t group = 256 / bins;
	std::vector<uint64_t> binned(bins, 0);
	uint64_t max_val = 0;
	for (size_t b = 0; b < bins; ++b) {
		uint64_t sum = 0;
		for (size_t j = 0; j < group; ++j) {
			sum += counts[b * group + j];
		}
		binned[b] = sum;
		if (sum > max_val) {
			max_val = sum;
		}
	}

	std::string out(bins, ' ');
	if (max_val == 0) {
		return out;
	}
	for (size_t b = 0; b < bins; ++b) {
		if (binned[b] == 0) {
			out[b] = RAMP[0];
		} else {
			size_t idx = 1 + static_cast<size_t>((binned[b] * (ramp_levels - 1)) / max_val);
			if (idx > ramp_levels) {
				idx = ramp_levels;
			}
			out[b] = RAMP[idx];
		}
	}
	return out;
}

struct HistogramBucket {
	uint8_t start_byte = 0;
	uint8_t end_byte = 0;
	uint64_t count = 0;
	double percent = 0.0;
};

inline std::vector<HistogramBucket> build_histogram_buckets(const std::array<uint64_t, 256> &counts,
                                                            size_t total,
                                                            size_t num_buckets = 8) {
	if (num_buckets == 0 || 256 % num_buckets != 0) {
		throw std::invalid_argument("num_buckets must divide 256");
	}
	const size_t width = 256 / num_buckets;
	std::vector<HistogramBucket> buckets;
	buckets.reserve(num_buckets);
	for (size_t i = 0; i < num_buckets; ++i) {
		HistogramBucket b;
		b.start_byte = static_cast<uint8_t>(i * width);
		b.end_byte = static_cast<uint8_t>((i + 1) * width - 1);
		for (size_t j = 0; j < width; ++j) {
			b.count += counts[i * width + j];
		}
		b.percent = total > 0 ? (100.0 * static_cast<double>(b.count) / static_cast<double>(total)) : 0.0;
		buckets.push_back(b);
	}
	return buckets;
}

inline std::string escape_json(const std::string &s) {
	std::ostringstream oss;
	for (unsigned char c : s) {
		switch (c) {
		case '"':
			oss << "\\\"";
			break;
		case '\\':
			oss << "\\\\";
			break;
		case '\b':
			oss << "\\b";
			break;
		case '\f':
			oss << "\\f";
			break;
		case '\n':
			oss << "\\n";
			break;
		case '\r':
			oss << "\\r";
			break;
		case '\t':
			oss << "\\t";
			break;
		default:
			if (c < 0x20) {
				oss << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c) << std::dec;
			} else {
				oss << static_cast<char>(c);
			}
			break;
		}
	}
	return oss.str();
}

} // namespace entropy

#endif // ENTROPY_HPP
