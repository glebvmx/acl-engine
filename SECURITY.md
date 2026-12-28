# Security reports

For Rattle ACL Engine, include the output of `acl version` when available. The latest standalone core is [v0.0.2](https://github.com/glebvmx/rattle-acl-engine/releases/tag/v0.0.2). Include the exact tag or commit you tested and identify the library, checker or adapter involved. The [assurance boundary](docs/verification.md#assurance-boundary) describes which components are trusted.

## Contact the maintainer

Use the repository's **Security** tab if a private reporting option is available. Otherwise, open a [minimal contact request](https://github.com/glebvmx/rattle-acl-engine/issues/new) asking the maintainer to arrange a private channel. A public issue is visible to everyone. Include only a component name and version there.

Keep sensitive details, reproducing inputs and traces private until a channel is agreed. Never send credentials, production ACLs, or identifiers for live hosts. Use synthetic addresses and independently constructed rules.

## Information for the private report

- The affected revision and, for a downloaded library, its SHA-256.
- The smallest sanitized case, expected decision and observed decision, including validity and rule index.
- The command, exit status, toolchain revision and whether the behavior occurred in the classifier, a diagnostic, a checked proof or an isolated kernel test.
- Any assumptions needed to reproduce the discrepancy and its impact.

If verification is incomplete or a receipt disagrees with its inputs, withhold the change. Preserve the original evidence for investigation. Coordinate publication of the reproducer and any fix with the maintainer.
