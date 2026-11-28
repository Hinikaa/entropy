// Shannon entropy of files and byte streams, in bits per byte.
// Useful for spotting compressed, encrypted, or packed regions during reverse
// engineering or malware triage.

#include "entropy.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#if defined(__unix__) || defined(__APPLE__)
#include <unistd.h>
static bool stdout_is_tty() {
	return isatty(STDOUT_FILENO) != 0;
}
#else
static bool stdout_is_tty() {
	return false;
}
#endif

namespace {

enum class ColorMode {
	Auto,
	Always,
	Never,
};

struct Options {
	std::optional<size_t> block_size;
	std::optional<size_t> step_size;
	bool histogram = false;
	bool classify = false;
	bool json = false;
	ColorMode color = ColorMode::Auto;
	std::vector<std::string> inputs;
};

struct Palette {
	bool enabled = false;

	const char *reset() const { return enabled ? "\x1b[0m" : ""; }
	const char *bold() const { return enabled ? "\x1b[1m" : ""; }
	const char *dim() const { return enabled ? "\x1b[90m" : ""; }
	const char *cyan() const { return enabled ? "\x1b[36m" : ""; }
	const char *blue() const { return enabled ? "\x1b[34m" : ""; }

	const char *for_class(entropy::Classification cls) const {
		if (!enabled) {
			return "";
		}
		switch (cls) {
		case entropy::Classification::Plaintext:
			return "\x1b[32m";
		case entropy::Classification::Structured:
			return "\x1b[33m";
		case entropy::Classification::CompressedOrEncrypted:
			return "\x1b[31m";
		}
		return "";
	}
};

bool should_use_color(ColorMode mode) {
	if (mode == ColorMode::Always) {
		return true;
	}
	if (mode == ColorMode::Never) {
		return false;
	}
	const char *no_color = std::getenv("NO_COLOR");
	if (no_color != nullptr && no_color[0] != '\0') {
		return false;
	}
	return stdout_is_tty();
}

void print_help(std::ostream &os) {
	os << "entropy " << entropy::VERSION << " - Shannon entropy analyzer (bits per byte)\n\n"
	   << "Usage:\n"
	   << "  entropy [OPTIONS] <file|- >...\n"
	   << "  entropy <file> <block-size>       (legacy block mode)\n\n"
	   << "Options:\n"
	   << "  -b, --block-size <SIZE>   Analyze in blocks (supports K, M, G suffixes)\n"
	   << "  -s, --step <SIZE>         Sliding-window step size (default: block-size)\n"
	   << "  -H, --histogram           Show ASCII byte-distribution sparkline & histogram\n"
	   << "  -c, --classify            Show classification label on single-file summary\n"
	   << "  -j, --json                Emit machine-readable JSON output\n"
	   << "      --no-color            Disable ANSI color output (also honors NO_COLOR)\n"
	   << "      --color               Force ANSI color output\n"
	   << "  -h, --help                Show this help message and exit\n"
	   << "  -V, --version             Show version and exit\n\n"
	   << "Classification:\n"
	   << "  < 5.5 bits/byte           plaintext\n"
	   << "  5.5 .. < 7.0 bits/byte    structured (native code, structured binary)\n"
	   << "  >= 7.0 bits/byte          compressed / encrypted\n\n"
	   << "Examples:\n"
	   << "  entropy firmware.bin\n"
	   << "  entropy -b 4K -s 1K firmware.bin\n"
	   << "  entropy --histogram README.md\n"
	   << "  cat payload.bin | entropy -c -\n"
	   << "  entropy --json *.bin\n";
}

std::vector<uint8_t> read_stream(std::istream &in) {
	std::vector<uint8_t> data;
	std::array<char, 65536> buf{};
	while (in.read(buf.data(), static_cast<std::streamsize>(buf.size())) || in.gcount() > 0) {
		const size_t n = static_cast<size_t>(in.gcount());
		data.insert(data.end(),
		            reinterpret_cast<const uint8_t *>(buf.data()),
		            reinterpret_cast<const uint8_t *>(buf.data()) + n);
	}
	return data;
}

std::vector<uint8_t> read_input(const std::string &path, std::string &display_name) {
	if (path == "-") {
		display_name = "<stdin>";
		return read_stream(std::cin);
	}
	display_name = path;
	std::ifstream f(path, std::ios::binary);
	if (!f) {
		throw std::runtime_error("cannot open '" + path + "'");
	}
	return read_stream(f);
}

std::string make_bar(double value, double max_value, size_t width = 20) {
	if (max_value <= 0.0) {
		return std::string(width, '.');
	}
	double ratio = value / max_value;
	if (ratio < 0.0) {
		ratio = 0.0;
	}
	if (ratio > 1.0) {
		ratio = 1.0;
	}
	const size_t filled = static_cast<size_t>(std::llround(ratio * static_cast<double>(width)));
	std::string bar(width, '.');
	for (size_t i = 0; i < filled && i < width; ++i) {
		bar[i] = '#';
	}
	return bar;
}

void print_histogram(const entropy::FileStats &stats, const Palette &pal) {
	const char *cls_col = pal.for_class(stats.classification);
	std::cout << pal.bold() << stats.name << pal.reset()
	          << pal.dim() << "  (" << stats.bytes << " bytes)" << pal.reset()
	          << "  " << cls_col << pal.bold() << std::fixed << std::setprecision(4)
	          << stats.entropy << pal.reset() << " bits/byte"
	          << "  " << cls_col << "[" << entropy::classification_label(stats.classification) << "]"
	          << pal.reset()
	          << pal.dim() << "  (" << stats.unique_bytes << "/256 unique)" << pal.reset() << "\n";

	const std::string spark = entropy::build_sparkline(stats.counts, 64);
	std::cout << pal.cyan() << "sparkline" << pal.reset()
	          << pal.dim() << " [00..ff]: " << pal.reset()
	          << cls_col << spark << pal.reset() << "\n";

	const auto buckets = entropy::build_histogram_buckets(stats.counts, stats.bytes, 8);
	uint64_t max_count = 0;
	for (const auto &b : buckets) {
		if (b.count > max_count) {
			max_count = b.count;
		}
	}

	for (const auto &b : buckets) {
		const std::string bar = make_bar(static_cast<double>(b.count),
		                                 static_cast<double>(max_count),
		                                 20);
		std::cout << pal.dim()
		          << "0x" << std::hex << std::nouppercase << std::setw(2) << std::setfill('0')
		          << static_cast<unsigned>(b.start_byte)
		          << "..0x" << std::setw(2) << std::setfill('0')
		          << static_cast<unsigned>(b.end_byte)
		          << std::dec << std::setfill(' ')
		          << pal.reset()
		          << "  " << std::setw(5) << std::fixed << std::setprecision(1) << b.percent << "%"
		          << "  |" << pal.blue() << bar << pal.reset() << "|\n";
	}
	std::cout << std::defaultfloat;
}

void print_blocks(const entropy::FileStats &stats,
                  const std::vector<entropy::BlockResult> &blocks,
                  size_t block_size,
                  size_t step_size,
                  const Palette &pal) {
	const char *hdr_col = pal.for_class(stats.classification);
	std::cout << pal.bold() << stats.name << pal.reset()
	          << pal.dim() << " (" << stats.bytes << " bytes";
	if (step_size != block_size) {
		std::cout << ", window " << block_size << "B, step " << step_size << "B";
	} else {
		std::cout << ", block " << block_size << "B";
	}
	std::cout << ", overall " << pal.reset()
	          << hdr_col << std::fixed << std::setprecision(4) << stats.entropy << pal.reset()
	          << pal.dim() << " bits/byte " << pal.reset()
	          << hdr_col << "[" << entropy::classification_label(stats.classification) << "]"
	          << pal.reset() << pal.dim() << ")" << pal.reset() << "\n";

	if (blocks.empty()) {
		std::cout << pal.dim() << "(empty input)" << pal.reset() << "\n";
		std::cout << std::defaultfloat;
		return;
	}

	int hex_width = 8;
	const size_t max_end = blocks.back().offset + blocks.back().length;
	if (max_end > 0xffffffffULL) {
		hex_width = 12;
	}

	for (const auto &blk : blocks) {
		const size_t end_off = blk.length > 0 ? (blk.offset + blk.length - 1) : blk.offset;
		const char *col = pal.for_class(blk.classification);
		const std::string bar = make_bar(blk.entropy, 8.0, 20);
		std::cout << pal.cyan() << entropy::format_hex_offset(blk.offset, hex_width) << pal.reset()
		          << pal.dim() << ".." << pal.reset()
		          << pal.cyan() << entropy::format_hex_offset(end_off, hex_width) << pal.reset()
		          << "  " << std::setw(6) << std::right << (std::to_string(blk.length) + "B")
		          << "  " << col << pal.bold() << std::fixed << std::setprecision(4) << blk.entropy << pal.reset()
		          << "  |" << col << bar << pal.reset() << "|"
		          << "  " << col << entropy::classification_label(blk.classification) << pal.reset()
		          << "\n";
	}
	std::cout << std::defaultfloat;
}

void print_json_entry(std::ostream &os,
                      const entropy::FileStats &stats,
                      const std::optional<std::vector<entropy::BlockResult>> &blocks,
                      std::optional<size_t> block_size,
                      std::optional<size_t> step_size,
                      bool include_histogram,
                      const std::string &indent) {
	os << indent << "{\n"
	   << indent << "  \"file\": \"" << entropy::escape_json(stats.name) << "\",\n"
	   << indent << "  \"bytes\": " << stats.bytes << ",\n"
	   << indent << "  \"entropy\": " << std::fixed << std::setprecision(6) << stats.entropy << ",\n"
	   << indent << "  \"classification\": \"" << entropy::classification_label(stats.classification) << "\",\n"
	   << indent << "  \"unique_bytes\": " << stats.unique_bytes;

	if (include_histogram) {
		const auto buckets = entropy::build_histogram_buckets(stats.counts, stats.bytes, 8);
		const std::string spark = entropy::build_sparkline(stats.counts, 64);
		os << ",\n"
		   << indent << "  \"sparkline\": \"" << entropy::escape_json(spark) << "\",\n"
		   << indent << "  \"histogram\": [\n";
		for (size_t i = 0; i < buckets.size(); ++i) {
			const auto &b = buckets[i];
			os << indent << "    {\"range\": \"0x"
			   << std::hex << std::nouppercase << std::setw(2) << std::setfill('0')
			   << static_cast<unsigned>(b.start_byte) << "-0x"
			   << std::setw(2) << std::setfill('0')
			   << static_cast<unsigned>(b.end_byte) << std::dec << std::setfill(' ')
			   << "\", \"count\": " << b.count
			   << ", \"percent\": " << std::fixed << std::setprecision(2) << b.percent << "}";
			if (i + 1 < buckets.size()) {
				os << ",";
			}
			os << "\n";
		}
		os << indent << "  ]";
	}

	if (blocks.has_value()) {
		os << ",\n"
		   << indent << "  \"block_size\": " << block_size.value() << ",\n"
		   << indent << "  \"step_size\": " << step_size.value() << ",\n"
		   << indent << "  \"blocks\": [\n";
		for (size_t i = 0; i < blocks->size(); ++i) {
			const auto &blk = (*blocks)[i];
			os << indent << "    {\"offset\": " << blk.offset
			   << ", \"hex_offset\": \"" << entropy::format_hex_offset(blk.offset) << "\""
			   << ", \"length\": " << blk.length
			   << ", \"entropy\": " << std::fixed << std::setprecision(6) << blk.entropy
			   << ", \"classification\": \"" << entropy::classification_label(blk.classification) << "\"}";
			if (i + 1 < blocks->size()) {
				os << ",";
			}
			os << "\n";
		}
		os << indent << "  ]";
	}

	os << "\n" << indent << "}";
	os << std::defaultfloat;
}

bool parse_args(int argc, char **argv, Options &opts, bool &exit_ok) {
	exit_ok = false;
	bool end_of_opts = false;
	bool any_flag = false;

	auto require_value = [&](int &i, const std::string &flag) -> std::string {
		if (i + 1 >= argc) {
			throw std::invalid_argument("missing argument for '" + flag + "'");
		}
		return argv[++i];
	};

	for (int i = 1; i < argc; ++i) {
		const std::string arg = argv[i];
		if (!end_of_opts && arg == "--") {
			end_of_opts = true;
			continue;
		}
		if (!end_of_opts && arg == "-") {
			opts.inputs.push_back(arg);
			continue;
		}
		if (!end_of_opts && arg.size() > 1 && arg[0] == '-') {
			any_flag = true;
			if (arg == "-h" || arg == "--help") {
				print_help(std::cout);
				exit_ok = true;
				return false;
			}
			if (arg == "-V" || arg == "--version") {
				std::cout << "entropy " << entropy::VERSION << "\n";
				exit_ok = true;
				return false;
			}
			if (arg == "-H" || arg == "--histogram") {
				opts.histogram = true;
				continue;
			}
			if (arg == "-c" || arg == "--classify") {
				opts.classify = true;
				continue;
			}
			if (arg == "-j" || arg == "--json") {
				opts.json = true;
				continue;
			}
			if (arg == "--no-color") {
				opts.color = ColorMode::Never;
				continue;
			}
			if (arg == "--color") {
				opts.color = ColorMode::Always;
				continue;
			}
			if (arg == "-b" || arg == "--block-size") {
				opts.block_size = entropy::parse_size(require_value(i, arg));
				continue;
			}
			if (arg.rfind("--block-size=", 0) == 0) {
				opts.block_size = entropy::parse_size(arg.substr(13));
				continue;
			}
			if (arg == "-s" || arg == "--step") {
				opts.step_size = entropy::parse_size(require_value(i, arg));
				continue;
			}
			if (arg.rfind("--step=", 0) == 0) {
				opts.step_size = entropy::parse_size(arg.substr(7));
				continue;
			}
			throw std::invalid_argument("unknown option '" + arg + "'");
		}
		opts.inputs.push_back(arg);
	}

	if (opts.step_size.has_value() && !opts.block_size.has_value()) {
		throw std::invalid_argument("--step requires --block-size");
	}
	if (opts.inputs.empty()) {
		std::cerr << "usage: entropy [OPTIONS] <file|- >...\n"
		          << "Try 'entropy --help' for more information.\n";
		return false;
	}

	// Preserve legacy `entropy <file> <block-size>` when no flags were provided.
	if (!any_flag && opts.inputs.size() == 2 && entropy::is_pure_digits(opts.inputs[1])) {
		std::error_code ec;
		if (!std::filesystem::exists(opts.inputs[1], ec)) {
			const size_t legacy_bs = entropy::parse_size(opts.inputs[1]);
			opts.inputs.pop_back();
			opts.block_size = legacy_bs;
			opts.classify = false;
			// Marker handled in main via legacy_block flag.
		}
	}

	return true;
}

} // namespace

int main(int argc, char **argv) {
	if (argc < 2) {
		std::cerr << "usage: entropy [OPTIONS] <file|- >...\n"
		          << "  no options: prints whole-file entropy\n"
		          << "  -b SIZE:    prints per-block entropy with hex offsets\n"
		          << "Try 'entropy --help' for more information.\n";
		return 1;
	}

	// Detect legacy `entropy <file> <block-size>` before general flag handling mutates inputs.
	bool legacy_block_mode = false;
	if (argc == 3 && argv[1][0] != '-' && entropy::is_pure_digits(argv[2])) {
		std::error_code ec;
		if (!std::filesystem::exists(argv[2], ec)) {
			legacy_block_mode = true;
		}
	}

	Options opts;
	bool exit_ok = false;
	try {
		if (!parse_args(argc, argv, opts, exit_ok)) {
			return exit_ok ? 0 : 1;
		}
	} catch (const std::exception &e) {
		std::cerr << "error: " << e.what() << "\n";
		return 1;
	}

	const Palette pal{should_use_color(opts.color)};
	const bool multi = opts.inputs.size() > 1;
	bool had_error = false;
	bool stdin_consumed = false;

	struct Entry {
		entropy::FileStats stats;
		std::optional<std::vector<entropy::BlockResult>> blocks;
	};
	std::vector<Entry> entries;

	for (const std::string &path : opts.inputs) {
		if (path == "-" && stdin_consumed) {
			std::cerr << "error: stdin ('-') specified more than once\n";
			had_error = true;
			continue;
		}
		if (path == "-") {
			stdin_consumed = true;
		}

		std::string display_name;
		std::vector<uint8_t> data;
		try {
			data = read_input(path, display_name);
		} catch (const std::exception &e) {
			std::cerr << "error: " << e.what() << "\n";
			had_error = true;
			continue;
		}

		Entry entry;
		entry.stats = entropy::analyze_buffer(display_name, data);
		if (opts.block_size.has_value()) {
			const size_t step = opts.step_size.value_or(*opts.block_size);
			entry.blocks = entropy::analyze_blocks(data, *opts.block_size, step);
		}
		entries.push_back(std::move(entry));
	}

	if (entries.empty()) {
		return 1;
	}

	if (opts.json) {
		const std::optional<size_t> step = opts.block_size.has_value()
		                                       ? std::optional<size_t>(opts.step_size.value_or(*opts.block_size))
		                                       : std::nullopt;
		if (multi) {
			std::cout << "[\n";
			for (size_t i = 0; i < entries.size(); ++i) {
				print_json_entry(std::cout, entries[i].stats, entries[i].blocks,
				                 opts.block_size, step, opts.histogram, "  ");
				if (i + 1 < entries.size()) {
					std::cout << ",";
				}
				std::cout << "\n";
			}
			std::cout << "]\n";
		} else {
			print_json_entry(std::cout, entries[0].stats, entries[0].blocks,
			                 opts.block_size, step, opts.histogram, "");
			std::cout << "\n";
		}
		return had_error ? 1 : 0;
	}

	if (legacy_block_mode && entries[0].blocks.has_value()) {
		for (const auto &blk : *entries[0].blocks) {
			std::cout << blk.offset << "\t" << blk.entropy << "\n";
		}
		return had_error ? 1 : 0;
	}

	for (size_t i = 0; i < entries.size(); ++i) {
		const auto &entry = entries[i];
		if (opts.histogram) {
			if (i > 0) {
				std::cout << "\n";
			}
			print_histogram(entry.stats, pal);
		}
		if (entry.blocks.has_value()) {
			if (i > 0 || opts.histogram) {
				std::cout << "\n";
			}
			const size_t bs = *opts.block_size;
			const size_t step = opts.step_size.value_or(bs);
			print_blocks(entry.stats, *entry.blocks, bs, step, pal);
		} else if (!opts.histogram) {
			if (!multi && !opts.classify) {
				std::cout << entry.stats.entropy << "\n";
			} else {
				const char *col = pal.for_class(entry.stats.classification);
				std::ostringstream lbl;
				lbl << "[" << entropy::classification_label(entry.stats.classification) << "]";
				std::cout << col << pal.bold() << std::fixed << std::setprecision(5)
				          << entry.stats.entropy << pal.reset()
				          << "  " << col << std::left << std::setw(24) << lbl.str() << pal.reset()
				          << "  " << entry.stats.name << "\n"
				          << std::defaultfloat;
			}
		}
	}

	return had_error ? 1 : 0;
}
