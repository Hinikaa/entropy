// Shannon entropy of a file, in bits per byte. Useful for spotting
// compressed/encrypted/packed regions during reverse engineering: plaintext
// and code sit well under 6, compressed and encrypted data crowds 7.5-8.
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

static double shannon_entropy(const std::vector<unsigned char> &data) {
	if (data.empty()) {
		return 0.0;
	}
	std::array<uint64_t, 256> counts{};
	for (unsigned char byte : data) {
		counts[byte]++;
	}
	double entropy = 0.0;
	double total = static_cast<double>(data.size());
	for (uint64_t count : counts) {
		if (count == 0) {
			continue;
		}
		double p = static_cast<double>(count) / total;
		entropy -= p * std::log2(p);
	}
	return entropy;
}

static std::vector<unsigned char> read_file(const std::string &path) {
	std::ifstream f(path, std::ios::binary);
	if (!f) {
		throw std::runtime_error("cannot open '" + path + "'");
	}
	return std::vector<unsigned char>(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

int main(int argc, char **argv) {
	if (argc < 2) {
		std::cerr << "usage: entropy <file> [block-size]\n"
		          << "  no block-size: prints whole-file entropy\n"
		          << "  block-size given: prints per-block entropy, one line per block\n";
		return 1;
	}

	std::vector<unsigned char> data;
	try {
		data = read_file(argv[1]);
	} catch (const std::exception &e) {
		std::cerr << "error: " << e.what() << "\n";
		return 1;
	}

	if (argc >= 3) {
		size_t block_size = static_cast<size_t>(std::stoul(argv[2]));
		if (block_size == 0) {
			std::cerr << "error: block-size must be positive\n";
			return 1;
		}
		for (size_t offset = 0; offset < data.size(); offset += block_size) {
			size_t end = std::min(offset + block_size, data.size());
			std::vector<unsigned char> block(data.begin() + offset, data.begin() + end);
			std::cout << offset << "\t" << shannon_entropy(block) << "\n";
		}
	} else {
		std::cout << shannon_entropy(data) << "\n";
	}

	return 0;
}
