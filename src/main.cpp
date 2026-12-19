#include <algorithm>
#include <cctype>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <vector>

#include "HashAlgorithms.h"
#include "cli.h"
#include "hash_utils.h"

namespace fs = std::filesystem;

namespace
{

    constexpr std::uintmax_t kLargeFileWarningBytes = 10 * 1024 * 1024; // 10 MiB

    std::string calculate_hash_for_bytes(const std::string &hash_name, const std::vector<unsigned char> &data)
    {
        if (hash_name == "md5")
            return hashmon::md5_bytes(data);
        if (hash_name == "sha1")
            return hashmon::sha1_bytes(data);
        if (hash_name == "sha224")
            return hashmon::sha224_bytes(data);
        if (hash_name == "sha256")
            return hashmon::sha256_bytes(data);
        if (hash_name == "sha384")
            return hashmon::sha384_bytes(data);
        if (hash_name == "sha512")
            return hashmon::sha512_bytes(data);
        if (hash_name == "crc32")
            return hashmon::crc32_bytes(data);
        if (hash_name == "crc64")
            return hashmon::crc64_bytes(data);
        throw std::runtime_error("Unsupported hash: " + hash_name);
    }

    std::vector<std::string> resolve_hashes(const std::vector<std::string> &requested)
    {
        std::vector<std::string> result;
        if (requested.empty() || std::find(requested.begin(), requested.end(), "all") != requested.end())
        {
            return {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "crc32", "crc64"};
        }
        for (const auto &hash : requested)
        {
            result.push_back(hash);
        }
        return result;
    }

    std::vector<std::string> match_hashfile_for_file(const std::string &path, const std::vector<std::string> &hash_lines)
    {
        std::vector<std::string> matches;
        for (const auto &line : hash_lines)
        {
            if (line.find(fs::path(path).filename().string()) != std::string::npos)
            {
                matches.push_back(line);
            }
        }
        return matches;
    }

    bool looks_like_hex_digest(const std::string &value)
    {
        if (value.empty())
            return false;
        for (char ch : value)
        {
            if (!std::isxdigit(static_cast<unsigned char>(ch)))
                return false;
        }
        return true;
    }

    bool is_supported_hash(const std::string &hash_name)
    {
        return hash_name == "md5" || hash_name == "sha1" || hash_name == "sha224" ||
               hash_name == "sha256" || hash_name == "sha384" || hash_name == "sha512" ||
               hash_name == "crc32" || hash_name == "crc64";
    }

    std::size_t expected_digest_hex_length(const std::string &hash_name)
    {
        if (hash_name == "md5")
            return 32;
        if (hash_name == "sha1")
            return 40;
        if (hash_name == "sha224")
            return 56;
        if (hash_name == "sha256")
            return 64;
        if (hash_name == "sha384")
            return 96;
        if (hash_name == "sha512")
            return 128;
        if (hash_name == "crc32")
            return 8;
        if (hash_name == "crc64")
            return 16;
        return 0;
    }

    enum class CompareState
    {
        NotCompared,
        Match,
        Mismatch,
        NoExpected
    };

    struct HashResult
    {
        std::string name;
        std::string value;
        CompareState compare_state = CompareState::NotCompared;
    };

    std::string extract_expected_hash_for_file(const std::string &path, const std::string &hash_name, const std::vector<std::string> &hash_lines)
    {
        const std::string target_name = fs::path(path).filename().string();
        const std::string normalized_hash_name = hashmon::lowercase(hash_name);

        for (const auto &line : hash_lines)
        {
            const std::string trimmed = hashmon::trim(line);
            if (trimmed.empty())
                continue;

            const auto equals_pos = trimmed.find('=');
            if (equals_pos != std::string::npos)
            {
                const std::string left = hashmon::trim(trimmed.substr(0, equals_pos));
                const std::string right = hashmon::trim(trimmed.substr(equals_pos + 1));
                const std::string lower_left = hashmon::lowercase(left);
                const bool has_hash_name = lower_left.find(normalized_hash_name) != std::string::npos;
                const bool has_file_name = lower_left.find(target_name) != std::string::npos || trimmed.find(target_name) != std::string::npos;
                if ((has_hash_name && has_file_name) || (lower_left == normalized_hash_name))
                {
                    if (!right.empty())
                        return right;
                }
                continue;
            }

            std::istringstream iss(trimmed);
            std::vector<std::string> tokens;
            std::string token;
            while (iss >> token)
            {
                tokens.push_back(token);
            }

            if (tokens.size() >= 2)
            {
                const std::string digest = tokens[0];
                std::string remainder;
                for (std::size_t i = 1; i < tokens.size(); ++i)
                {
                    remainder += tokens[i];
                    if (i + 1 < tokens.size())
                        remainder += " ";
                }

                std::string canonical_remainder = hashmon::trim(remainder);
                if (canonical_remainder.front() == '*' && !canonical_remainder.empty())
                    canonical_remainder.erase(0, 1);
                if (!canonical_remainder.empty() && canonical_remainder.back() == '*')
                    canonical_remainder.pop_back();

                if (looks_like_hex_digest(digest) && (canonical_remainder.find(target_name) != std::string::npos || canonical_remainder.find(hashmon::lowercase(target_name)) != std::string::npos))
                {
                    return digest;
                }
            }

            if (tokens.size() == 1 && looks_like_hex_digest(tokens[0]))
            {
                return tokens[0];
            }
        }

        return "";
    }

    CompareState evaluate_compare_state(const std::string &path, const std::string &hash_name, const std::string &hash_value,
                                         const std::string &compare_target, const std::vector<std::string> &hash_lines,
                                         const std::string &direct_expected_hash, const std::string &direct_expected_algorithm)
    {
        if (compare_target.empty())
            return CompareState::NotCompared;

        std::string expected;
        if (fs::exists(compare_target))
        {
            expected = extract_expected_hash_for_file(path, hash_name, hash_lines);
            if (expected.empty())
                return CompareState::NoExpected;
        }
        else if (!direct_expected_hash.empty() && (direct_expected_algorithm.empty() || hash_name == direct_expected_algorithm))
        {
            expected = direct_expected_hash;
        }
        else
        {
            return CompareState::NotCompared;
        }

        return hashmon::lowercase(hash_value) == hashmon::lowercase(hashmon::trim(expected))
                   ? CompareState::Match
                   : CompareState::Mismatch;
    }

    void print_text_results(const std::string &path, const std::vector<HashResult> &results)
    {
        std::cout << "File: " << path << "\n";
        for (const auto &result : results)
        {
            std::cout << result.name << ": " << result.value;
            if (result.compare_state == CompareState::Match)
                std::cout << "  [MATCH]";
            else if (result.compare_state == CompareState::Mismatch)
                std::cout << "  [NO MATCH]";
            else if (result.compare_state == CompareState::NoExpected)
                std::cout << "  [NO EXPECTED HASH]";
            std::cout << "\n";
        }
    }

    void print_json_results(const std::string &path, const std::vector<HashResult> &results)
    {
        std::cout << "{\n  \"file\": \"" << path << "\",\n  \"hashes\": {\n";
        for (std::size_t i = 0; i < results.size(); ++i)
        {
            const auto &result = results[i];
            std::cout << "    \"" << result.name << "\": \"" << result.value << "\"" << (i + 1 < results.size() ? "," : "") << "\n";
        }
        std::cout << "  }\n}\n";
    }

    void print_csv_results(const std::string &path, const std::vector<HashResult> &results)
    {
        std::cout << "file,hash,value\n";
        for (const auto &result : results)
        {
            std::cout << path << "," << result.name << "," << result.value << "\n";
        }
    }

} // namespace

std::string format_localized_integer(std::uintmax_t value)
{
    try
    {
        std::ostringstream oss;
        oss.imbue(std::locale("")); // user/system locale (from LANG/LC_* on Linux)
        oss << value;
        return oss.str();
    }
    catch (...)
    {
        return std::to_string(value); // fallback if locale setup fails
    }
}

int main(int argc, char **argv)
{
    try
    {
        const auto options = hashmon::parse_command_line(argc, argv);
        if (options.help)
        {
            if (options.error)
            {
                std::cerr << "Error: " << options.error_message << "\n\n";
            }
            hashmon::print_help(argv[0]);
            return options.error ? 1 : 0;
        }

        const std::vector<std::string> hashes_to_run = resolve_hashes(options.hashes);
        const std::vector<std::string> file_names = hashmon::expand_file_pattern(options.filename);
        if (file_names.empty())
        {
            std::cerr << "No files matched pattern: " << options.filename << "\n";
            return 1;
        }

        std::vector<std::string> hash_lines;
        std::string direct_expected_hash;
        std::string direct_expected_algorithm;
        const std::string compare_target = hashmon::trim(options.compare_target);
        if (!compare_target.empty())
        {
            if (fs::exists(compare_target))
            {
                if (hashmon::has_wildcard(options.filename))
                {
                    std::cerr << "Wildcard filename is not compatible with --compare\n";
                    return 1;
                }
                hash_lines = hashmon::read_hashfile_lines(compare_target);
            }
            else
            {
                const std::string lower_target = hashmon::lowercase(compare_target);
                const std::size_t colon_pos = lower_target.find(':');

                if (colon_pos != std::string::npos)
                {
                    direct_expected_algorithm = hashmon::lowercase(hashmon::trim(compare_target.substr(0, colon_pos)));
                    direct_expected_hash = hashmon::trim(compare_target.substr(colon_pos + 1));

                    if (!is_supported_hash(direct_expected_algorithm))
                    {
                        std::cerr << "Unsupported hash algorithm in --compare: " << direct_expected_algorithm << "\n";
                        return 1;
                    }
                    if (direct_expected_hash.empty())
                    {
                        std::cerr << "Missing hash value in --compare\n";
                        return 1;
                    }
                    if (!looks_like_hex_digest(direct_expected_hash))
                    {
                        std::cerr << "Compare hash value must contain only hexadecimal characters\n";
                        return 1;
                    }
                    const std::size_t expected_length = expected_digest_hex_length(direct_expected_algorithm);
                    if (direct_expected_hash.size() != expected_length)
                    {
                        std::cerr << "Hash length for " << direct_expected_algorithm << " must be " << expected_length << " hexadecimal characters\n";
                        return 1;
                    }
                    if (std::find(hashes_to_run.begin(), hashes_to_run.end(), direct_expected_algorithm) == hashes_to_run.end())
                    {
                        std::cerr << "Compare algorithm " << direct_expected_algorithm << " is not included in selected hashes\n";
                        return 1;
                    }
                }
                else if (looks_like_hex_digest(compare_target))
                {
                    if (hashes_to_run.size() != 1)
                    {
                        std::cerr << "Bare compare hash requires exactly one hash algorithm; use --hash sha256 or sha256:<digest>\n";
                        return 1;
                    }
                    direct_expected_algorithm = hashmon::lowercase(hashes_to_run[0]);
                    direct_expected_hash = compare_target;
                    const std::size_t expected_length = expected_digest_hex_length(direct_expected_algorithm);
                    if (direct_expected_hash.size() != expected_length)
                    {
                        std::cerr << "Hash length for " << direct_expected_algorithm << " must be " << expected_length << " hexadecimal characters\n";
                        return 1;
                    }
                }
                else
                {
                    std::cerr << "Compare target must be an existing hashfile or a valid hash value\n";
                    return 1;
                }
            }
        }

        bool all_comparisons_ok = true;
        for (const auto &file_name : file_names)
        {
            std::error_code ec;
            const auto file_size = fs::file_size(file_name, ec);
            if (!ec && file_size > kLargeFileWarningBytes)
            {
                const std::uintmax_t file_size_kb = file_size / 1024;
                std::cout << "[Working large-file] " << file_name << " (" << format_localized_integer(file_size_kb) << " KB)\n";
            }

            const std::vector<unsigned char> file_bytes = hashmon::read_file_bytes(file_name);

            std::vector<std::string> hash_values(hashes_to_run.size());
            std::vector<std::exception_ptr> hash_errors(hashes_to_run.size());
            std::vector<std::thread> workers;
            workers.reserve(hashes_to_run.size());

            for (std::size_t i = 0; i < hashes_to_run.size(); ++i)
            {
                workers.emplace_back([&, i]()
                                     {
                    try
                    {
                        hash_values[i] = calculate_hash_for_bytes(hashes_to_run[i], file_bytes);
                    }
                    catch (...)
                    {
                        hash_errors[i] = std::current_exception();
                    } });
            }

            for (auto &worker : workers)
            {
                worker.join();
            }

            for (const auto &error : hash_errors)
            {
                if (error)
                {
                    std::rethrow_exception(error);
                }
            }

            std::vector<HashResult> results;
            results.reserve(hashes_to_run.size());
            for (std::size_t i = 0; i < hashes_to_run.size(); ++i)
            {
                const std::string &hash_name = hashes_to_run[i];
                const std::string &value = hash_values[i];
                const CompareState compare_state = evaluate_compare_state(file_name, hash_name, value, compare_target, hash_lines, direct_expected_hash, direct_expected_algorithm);
                if (compare_state == CompareState::Mismatch || compare_state == CompareState::NoExpected)
                {
                    all_comparisons_ok = false;
                }
                results.push_back({hash_name, value, compare_state});
            }

            if (options.format == "text")
            {
                print_text_results(file_name, results);
            }
            else if (options.format == "json")
            {
                print_json_results(file_name, results);
            }
            else if (options.format == "csv")
            {
                print_csv_results(file_name, results);
            }
        }

        return all_comparisons_ok ? 0 : 2;
    }
    catch (const std::exception &ex)
    {
        std::cerr << "Error: " << ex.what() << "\n";
        return 1;
    }
}
