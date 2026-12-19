#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <sys/wait.h>
#include <vector>

namespace fs = std::filesystem;

struct CommandResult
{
    int exit_code = -1;
    std::string output;
};

static std::string shell_quote(const std::string &value)
{
    std::string quoted = "'";
    for (char ch : value)
    {
        if (ch == '\'')
        {
            quoted += "'\\''";
        }
        else
        {
            quoted += ch;
        }
    }
    quoted += "'";
    return quoted;
}

static CommandResult run_command(const std::string &command, const fs::path &output_path)
{
    const std::string full_command = command + " > " + shell_quote(output_path.string()) + " 2>&1";
    const int raw_status = std::system(full_command.c_str());

    int exit_code = raw_status;
    if (raw_status != -1)
    {
        if (WIFEXITED(raw_status))
        {
            exit_code = WEXITSTATUS(raw_status);
        }
        else if (WIFSIGNALED(raw_status))
        {
            exit_code = 128 + WTERMSIG(raw_status);
        }
    }

    std::ifstream input(output_path);
    std::stringstream buffer;
    buffer << input.rdbuf();

    return {exit_code, buffer.str()};
}

static bool expect_exit_code(const CommandResult &result, int expected, const std::string &label)
{
    if (result.exit_code != expected)
    {
        std::cerr << label << ": expected exit code " << expected
                  << ", got " << result.exit_code << "\n--- output ---\n"
                  << result.output << "\n";
        return false;
    }
    return true;
}

static bool expect_nonzero_exit(const CommandResult &result, const std::string &label)
{
    if (result.exit_code == 0)
    {
        std::cerr << label << ": expected nonzero exit code, got 0\n--- output ---\n"
                  << result.output << "\n";
        return false;
    }
    return true;
}

static bool expect_contains(const CommandResult &result, const std::string &needle, const std::string &label)
{
    if (result.output.find(needle) == std::string::npos)
    {
        std::cerr << label << ": expected output to contain \"" << needle << "\"\n--- output ---\n"
                  << result.output << "\n";
        return false;
    }
    return true;
}

static bool expect_not_contains(const CommandResult &result, const std::string &needle, const std::string &label)
{
    if (result.output.find(needle) != std::string::npos)
    {
        std::cerr << label << ": expected output not to contain \"" << needle << "\"\n--- output ---\n"
                  << result.output << "\n";
        return false;
    }
    return true;
}

int main()
{
    const fs::path root = fs::current_path();
    const fs::path temp_dir = root / "tmp_cli_test";
    fs::create_directories(temp_dir);
    const fs::path output_file = temp_dir / "command-output.txt";

    const fs::path sample = temp_dir / "sample.txt";
    {
        std::ofstream sample_stream(sample);
        sample_stream << "hello world\n";
    }

    const std::string binary = shell_quote((root / "hashmon").string());
    const std::string sample_arg = shell_quote(sample.string());
    const std::string expected_hash = "a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447";
    const std::string wrong_hash(64, '0');

    bool ok = true;

    const auto help_result = run_command(binary + " --help", output_file);
    ok &= expect_exit_code(help_result, 0, "--help");
    ok &= expect_contains(help_result, "Usage:", "--help output");

    const auto json_result = run_command(binary + " --format json --hash SHA256 " + sample_arg, output_file);
    ok &= expect_exit_code(json_result, 0, "json output");
    ok &= expect_contains(json_result, "\"file\": \"" + sample.string() + "\"", "json output file");
    ok &= expect_contains(json_result, "\"sha256\": \"" + expected_hash + "\"", "json output digest");

    const auto csv_result = run_command(binary + " --format csv --hash SHA256 " + sample_arg, output_file);
    ok &= expect_exit_code(csv_result, 0, "csv output");
    ok &= expect_contains(csv_result, "file,hash,value", "csv output header");
    ok &= expect_contains(csv_result, sample.string() + ",sha256," + expected_hash, "csv output row");

    const auto text_result = run_command(binary + " --hash SHA256 " + sample_arg, output_file);
    ok &= expect_exit_code(text_result, 0, "text output");
    ok &= expect_contains(text_result, "sha256: " + expected_hash, "text output digest");

    const auto all_hashes_result = run_command(binary + " " + sample_arg, output_file);
    ok &= expect_exit_code(all_hashes_result, 0, "default all hashes");
    for (const std::string &hash_name : {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "crc32", "crc64"})
    {
        ok &= expect_contains(all_hashes_result, std::string(hash_name) + ": ", "default all hashes output");
    }

    const auto ordered_result = run_command(binary + " --hash md5,sha256 " + sample_arg, output_file);
    ok &= expect_exit_code(ordered_result, 0, "ordered hashes");
    const std::size_t md5_position = ordered_result.output.find("md5: ");
    const std::size_t sha256_position = ordered_result.output.find("sha256: ");
    if (md5_position == std::string::npos || sha256_position == std::string::npos || md5_position > sha256_position)
    {
        std::cerr << "ordered hashes: expected md5 output before sha256 output\n--- output ---\n"
                  << ordered_result.output << "\n";
        ok = false;
    }

    const std::vector<std::pair<std::string, std::string>> failure_cases = {
        {"--hash CRC32 missing.txt", "missing file"},
        {"--compare hashfile.txt " + sample_arg, "missing compare hashfile"},
        {"--format bonk " + sample_arg, "bad format"},
        {"--hash does-not-exist " + sample_arg, "bad hash algorithm"},
        {"--unknown-option " + sample_arg, "unknown option"},
        {"--compare " + shell_quote((temp_dir / "missing-hashfile.txt").string()) + " " + sample_arg, "nonexistent compare hashfile"},
        {"--compare 0123456789abcdef --hash md5,sha256 " + sample_arg, "bare compare hash with multiple algorithms"},
        {"--compare foo:bar " + sample_arg, "unknown compare algorithm"},
        {"--compare sha256: " + sample_arg, "empty compare digest"},
        {"--compare sha256:0123456789abcdef " + sample_arg, "short compare digest for algorithm"},
        {"--compare 0123456789abcdef --hash sha256 " + sample_arg, "short bare compare digest"},
        {"--compare sha256:" + std::string(64, 'g') + " " + sample_arg, "non-hex compare digest"},
        {"--compare sha256:" + expected_hash + " --hash md5 " + sample_arg, "compare algorithm not selected"},
    };

    for (const auto &[arguments, label] : failure_cases)
    {
        const auto result = run_command(binary + " " + arguments, output_file);
        ok &= expect_nonzero_exit(result, label);
    }

    const fs::path hashfile = temp_dir / "hashfile.txt";
    {
        std::ofstream hashfile_stream(hashfile);
        hashfile_stream << "SHA256 sample.txt = " << expected_hash << "\n";
    }

    const auto hashfile_match = run_command(
        binary + " --format text --hash SHA256 --compare " + shell_quote(hashfile.string()) + " " + sample_arg,
        output_file);
    ok &= expect_exit_code(hashfile_match, 0, "hashfile comparison");
    ok &= expect_contains(hashfile_match, "[MATCH]", "hashfile comparison output");
    ok &= expect_not_contains(hashfile_match, "[NO MATCH]", "hashfile comparison output");

    const fs::path sha256sum_style_hashfile = temp_dir / "sha256sum-style.txt";
    {
        std::ofstream sha256sum_style_stream(sha256sum_style_hashfile);
        sha256sum_style_stream << expected_hash << "  sample.txt\n";
    }

    const auto sha256sum_style_result = run_command(
        binary + " --format text --hash SHA256 --compare " + shell_quote(sha256sum_style_hashfile.string()) + " " + sample_arg,
        output_file);
    ok &= expect_exit_code(sha256sum_style_result, 0, "sha256sum-style comparison");
    ok &= expect_contains(sha256sum_style_result, "[MATCH]", "sha256sum-style comparison output");
    ok &= expect_not_contains(sha256sum_style_result, "[NO MATCH]", "sha256sum-style comparison output");

    const auto direct_hash_result = run_command(
        binary + " --format text --hash SHA256 --compare " + expected_hash + " " + sample_arg,
        output_file);
    ok &= expect_exit_code(direct_hash_result, 0, "direct bare digest comparison");
    ok &= expect_contains(direct_hash_result, "[MATCH]", "direct bare digest comparison output");
    ok &= expect_not_contains(direct_hash_result, "[NO MATCH]", "direct bare digest comparison output");

    const auto prefixed_hash_result = run_command(
        binary + " --format text --hash SHA256 --compare sha256:" + expected_hash + " " + sample_arg,
        output_file);
    ok &= expect_exit_code(prefixed_hash_result, 0, "direct prefixed digest comparison");
    ok &= expect_contains(prefixed_hash_result, "[MATCH]", "direct prefixed digest comparison output");
    ok &= expect_not_contains(prefixed_hash_result, "[NO MATCH]", "direct prefixed digest comparison output");

    const fs::path mismatch_hashfile = temp_dir / "hashfile-mismatch.txt";
    {
        std::ofstream mismatch_stream(mismatch_hashfile);
        mismatch_stream << "SHA256 sample.txt = " << wrong_hash << "\n";
    }

    const auto hashfile_mismatch = run_command(
        binary + " --format text --hash SHA256 --compare " + shell_quote(mismatch_hashfile.string()) + " " + sample_arg,
        output_file);
    ok &= expect_exit_code(hashfile_mismatch, 2, "hashfile mismatch");
    ok &= expect_contains(hashfile_mismatch, "[NO MATCH]", "hashfile mismatch output");

    const auto direct_mismatch = run_command(
        binary + " --format text --hash SHA256 --compare sha256:" + wrong_hash + " " + sample_arg,
        output_file);
    ok &= expect_exit_code(direct_mismatch, 2, "direct digest mismatch");
    ok &= expect_contains(direct_mismatch, "[NO MATCH]", "direct digest mismatch output");

    const auto json_mismatch = run_command(
        binary + " --format json --hash SHA256 --compare sha256:" + wrong_hash + " " + sample_arg,
        output_file);
    ok &= expect_exit_code(json_mismatch, 2, "json digest mismatch");
    ok &= expect_contains(json_mismatch, "\"sha256\": \"" + expected_hash + "\"", "json mismatch output digest");

    const fs::path other_file_hashfile = temp_dir / "hashfile-other-file.txt";
    {
        std::ofstream other_stream(other_file_hashfile);
        other_stream << "SHA256 other.txt = " << wrong_hash << "\n";
    }

    const auto missing_entry_result = run_command(
        binary + " --format text --hash SHA256 --compare " + shell_quote(other_file_hashfile.string()) + " " + sample_arg,
        output_file);
    ok &= expect_exit_code(missing_entry_result, 2, "hashfile missing entry");
    ok &= expect_contains(missing_entry_result, "[NO EXPECTED HASH]", "hashfile missing entry output");

    if (!ok)
    {
        return 1;
    }

    std::cout << "cli tests passed\n";
    return 0;
}
