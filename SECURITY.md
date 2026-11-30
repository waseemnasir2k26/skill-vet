# Security policy

## Reporting a vulnerability in skill-vet

If you find a way to make skill-vet execute code from a scanned folder, write outside its temp directory, leak a secret it should have redacted, or crash in a way that hides findings, please report it privately.

Use GitHub's private vulnerability reporting on this repository (Security tab, "Report a vulnerability"). If that is not available, open an issue that says only "security contact request" (no details) and I will reach out, or use the contact form on https://skynetjoe.com and mention "skill-vet security".

Please include the smallest input that reproduces the problem. I aim to reply within a few days and will credit you in the changelog unless you prefer not to be named.

## Reporting a missed detection

A malicious skill that skill-vet does not flag is not a vulnerability in the tool, since static analysis cannot catch everything. It is still useful. Open a normal issue with a sanitised sample (use `example.invalid` hosts and fake tokens) so a rule can be added.

## Safe handling notes

- skill-vet only reads files. It never runs scanned code and never follows symlinks out of the scanned folder.
- Git URLs are shallow-cloned into a temporary directory with the `ext::` and `file` transports disabled, then deleted.
- Findings redact anything matching a known secret format. Redaction is pattern based, so do not publish raw reports from folders you know contain secrets.
