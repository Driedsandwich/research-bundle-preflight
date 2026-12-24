# Security policy

## Supported state

Security fixes target the latest revision on the default branch.

## Reporting a vulnerability

Do not paste suspected credentials, private archives, exploit details, or personal data into a public issue. Use GitHub's private vulnerability-reporting feature if it is available for this repository.

If private vulnerability reporting is not available, open only a minimal public issue asking the maintainer to enable a private reporting route. Do not include sensitive technical detail in that issue.

A useful private report should include:

- the affected command and input type;
- a minimal synthetic reproducer that contains no real secret or personal data;
- the observed and expected result;
- the Python version and operating system;
- whether the issue could expose data, bypass an archive check, or misreport Manifest integrity.

## Security boundary

The tool is a preflight scanner with intentionally limited pattern coverage. Text is searched in the encodings listed in `README.md`; others can reduce detection coverage. A `PASS` is not a guarantee that an archive is safe, secret-free, malware-free, or legally publishable.
