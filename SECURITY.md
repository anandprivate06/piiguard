# Security policy

## Supported versions

Only the latest released version receives fixes while the project is in 0.x.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private
vulnerability reporting ("Report a vulnerability" on the repository's Security tab).
Contact address: hello@vexlari.tech.

Include a description, a minimal reproduction using synthetic data, and the impact. We aim to
acknowledge reports within 7 days.

Examples of security-relevant issues:

- a detector that misses a whole class of values it claims to cover (silent leak);
- a regular expression with catastrophic backtracking (denial of service);
- vault handling that exposes originals (permissions, temp files);
- reports or logs that include original values.

## Data handling

pii-scrub runs locally and makes no network calls. Vault files contain original values in plain
text: protect and delete them like any other sensitive file.
