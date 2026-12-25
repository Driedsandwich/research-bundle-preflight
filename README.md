# Research Bundle Preflight

A dependency-free Python command-line tool for checking a research ZIP or directory before external publication.

It is designed to catch a narrow set of expensive, easy-to-miss release defects:

- unsafe ZIP paths, duplicate members, symbolic links in ZIPs or scanned directories, encrypted entries, and CRC failures;
- ZIPs that would unpack to more than 4 GiB (change with `--max-unpacked-bytes`), more than the free temporary space, or more than 100,000 members, which are refused before unpacking;
- missing files, size drift, and SHA-256 drift against a CSV or JSON manifest;
- five high-signal secret patterns (`sk-` keys as used by OpenAI, GitHub tokens, AWS access key IDs, Slack tokens, and PEM private-key headers of the plain, RSA, EC, OpenSSH and DSA kinds; keys in other formats, such as Hugging Face or Google API keys, are not detected) in files of any size, including binary files, UTF-16 and Shift_JIS text, and files packed in ZIP, tar, gzip, bzip2, xz, or zlib form;
- environment-specific user and container paths that may disclose local context;
- optional email-address detection in text files.

PDFs, 7z, RAR, Zstandard, Parquet, HDF5, and other formats that the standard library cannot open are listed as uninspected, as are unreadable files and archives nested more than five levels deep. The result is then `INCOMPLETE` rather than `PASS`.

The report is JSON. Suspected secrets are fingerprinted and redacted rather than copied into the report.

## Quick start

Python 3.10 or later is recommended. No third-party packages are required.

```bash
python source_or_materials/research_bundle_preflight.py path/to/bundle.zip
```

Write the report to a file:

```bash
python source_or_materials/research_bundle_preflight.py \
  path/to/bundle.zip \
  --json-output preflight-report.json
```

Ask the scanner to treat email addresses as findings:

```bash
python source_or_materials/research_bundle_preflight.py \
  path/to/bundle.zip \
  --strict-emails
```

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | `PASS`: no findings were detected. |
| `1` | `PASS_WITH_FINDINGS`, `INCOMPLETE`, or `FAIL`: review the JSON report. |
| `2` | Operational error: invalid input, unreadable ZIP, or invalid arguments. |

The JSON `status` field distinguishes findings from failures.

## Manifest support

The tool automatically looks for `PACKAGE_MANIFEST.csv` and then `PACKAGE_MANIFEST.json` at the scan root. A different CSV or JSON manifest can be supplied with `--manifest`.

Recognized fields include:

- path: `relative_path`, `path`, `file`, or `name`;
- size: `size_bytes` or `size`;
- hash: `sha256`, `sha256sum`, or `hash`.

Blank size or SHA-256 values are allowed. Manifest paths must remain inside the scan root.

## Status model

- `PASS`: no findings, and nothing is listed under `uninspected`.
- `PASS_WITH_FINDINGS`: only non-blocking findings, such as environment-specific paths.
- `INCOMPLETE`: no high-severity finding, but some content was not read. `uninspected` lists each path, its size, and the reason.
- `FAIL`: a high-severity condition, such as archive traversal, a secret-like token, or manifest drift.

## Privacy-oriented behavior

- The report records the input name, not its absolute local path.
- Suspected secret values are never emitted verbatim.
- Each suspected value receives a short SHA-256 fingerprint and the preview is replaced with `<redacted>`, so repeated findings can be correlated without exposing a substring.
- The JSON report and handled parse/read errors avoid absolute local paths.
- The tool does not upload, publish, or transmit the inspected content.

## Validation

Run the included tests:

```bash
python -m unittest discover -s tests -v
```

The 27-test suite covers matching CSV and JSON Manifests, a manifested ZIP extracted through a symlinked temporary-root path, path traversal, secret redaction, environment-path detection, Manifest hash drift, malformed-Manifest path privacy, duplicate Manifest paths, directory symlinks, the unpacked-size and member limits, malformed size fields, and the window ends, encodings, packed files, and uninspected content. `validation/TEST_REPORT.md` records the 2026-08-22 release validation (ten tests); `validation/SHA256SUMS.txt` covers the current files.

## Scope and non-goals

This is a release preflight, not a complete security product.

It does **not**:

- understand binary formats: it finds a secret there only when it appears literally in the bytes;
- search text in encodings other than UTF-8, UTF-16, UTF-32 with a byte-order mark, Shift_JIS, and ISO-2022-JP;
- detect every possible credential or personal identifier;
- provide malware scanning;
- establish copyright, license, privacy, or regulatory compliance;
- prove that a research result is correct or reproducible;
- make external changes.

A `PASS` therefore means only that the implemented checks found no issue.

## Maintainer and development disclosure

Maintainer and publisher: `Driedsandwich`.

Development disclosure: The initial implementation and documentation were developed with generative AI assistance and human review. The included tests and validation records, not the AI system's output, define the verified scope.

## License

Released under the MIT License. See `LICENSE`.
