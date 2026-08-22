# Release validation report

## Environment

- Validation time: 2026-08-22T13:38:59+09:00
- Operating system: Debian GNU/Linux 13 (trixie), Linux kernel 6.18.35, x86_64
- Runtime: Python 3.13.5
- Declared syntax floor checked with `ast.parse(..., feature_version=(3, 10))`
- Network access: not required
- Third-party dependencies: none

## Repair target

A manifested ZIP could fail before Manifest comparison when its extraction directory was reached through a symbolic-link path but Manifest discovery returned the resolved path. The repair resolves the comparison root before computing the relative Manifest path. A deterministic regression test now creates a real temporary directory and a symbolic-link alias, then forces ZIP extraction through the alias.

## Commands executed

`python -m compileall -q source_or_materials tests`

`python -m unittest discover -s tests -v`

`TMPDIR=<symlink-to-real-temp-directory> python -m unittest discover -s tests -v`

`python source_or_materials/research_bundle_preflight.py . --strict-emails --json-output validation/self_scan_report.json`

## Results

- Syntax compilation: PASS
- Python 3.10 grammar parse: PASS
- Automated tests under the default temporary directory: PASS, 10/10
- Automated tests with `TMPDIR` set to a symbolic-link path: PASS, 10/10
- Repository-root strict-email self-scan: PASS, zero findings
- Repository file checksums: regenerated after the repaired bytes were frozen
- External publication or network write: NOT PERFORMED

## Automated runtime-tested cases

1. Safe ZIP with a matching CSV SHA-256 Manifest.
2. Manifested ZIP extracted through an explicitly symlinked temporary-root path.
3. Matching JSON Manifest.
4. ZIP path traversal blocked before extraction.
5. Secret-like token detected without echoing any substring of the token.
6. Environment-specific path reported without being treated as a secret.
7. Manifest hash drift detected as a failure.
8. Malformed-Manifest reporting does not disclose the temporary absolute path.
9. Duplicate Manifest paths are rejected.
10. Directory symbolic links are rejected without disclosing their target path.

## Additional repair probes

The resolved-root repair was exercised against all three Manifest-discovery forms under a symlinked temporary root:

- `PACKAGE_MANIFEST.csv` at the ZIP root: PASS, one row checked;
- one top-level directory containing `PACKAGE_MANIFEST.csv`: PASS, one row checked;
- an explicitly selected subdirectory Manifest: PASS, one row checked.

A tampered manifested ZIP failed with both `MANIFEST_SIZE_MISMATCH` and `MANIFEST_HASH_MISMATCH`; Manifest checks were performed rather than replaced by a parse error.

The following archive branches were also independently runtime-triggered and produced their expected blocking findings:

- duplicate ZIP member name: `DUPLICATE_ARCHIVE_NAME`;
- ZIP symbolic-link entry: `ARCHIVE_SYMLINK`;
- encrypted ZIP entry: `ENCRYPTED_ARCHIVE_ENTRY`;
- corrupted ZIP payload: `ZIP_CRC_FAILURE`.

## Self-scan and checksum order

The stored self-scan report was generated from a directory named `research-bundle-preflight` after temporarily omitting `validation/self_scan_report.json` and `validation/SHA256SUMS.txt`, avoiding self-reference and matching the intended repository-root layout. `validation/SHA256SUMS.txt` was generated last and covers every repository file except itself.

## Unverified areas

- Python runtimes other than Python 3.13.5 for this exact reissued byte set;
- actual Windows filesystem behavior;
- actual macOS execution of this exact reissued byte set, although the path-alias condition is covered by the explicit symbolic-link fixture;
- very large archives and adversarial compression ratios;
- archive formats other than ZIP;
- text encoded outside the UTF-8 family, such as UTF-16;
- exhaustive secret, malware, legal, or privacy scanning.
