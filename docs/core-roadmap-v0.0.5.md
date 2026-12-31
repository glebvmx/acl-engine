# Rattle ACL Core 0.0.5 roadmap

[Project roadmap](../ROADMAP.md) · [Core 0.0.4 baseline](core-v0.0.4.md) · [Engine 0.0.20 plan](roadmap-v0.0.20.md) · [Audit cases C04–C05 and C10–C12](RFC.md#core)

**Proposed.** Make the [protocol and mapped address probes](rfc-audit.md#protocols-and-mapped-addresses) repeatable in the standard suite. A caller supplies a complete normalized header, its family, the final protocol and a fragment flag. Keep packet decoding, text parsing, reassembly and installation outside the public Core target.

## A. Specify the accepted domain

- [ ] **A1. State the protocol rule independently.** In [AnTT](../specs/Lib.antt), characterize the families and protocols accepted by both header and predicate validation for the canonical inputs below. Prove both directions against the explicit six pairs. Reuse the [mixed root proofs](../specs/Mixed.antt) where applicable.
- [ ] **A2. Separate field validity from protocol support.** Check source and destination at each family's maximum and one above, and ports at 0, 65535 and 65536. Use AnTT naturals for overflows that Rattle types cannot represent. Require refusal before matching.
- [ ] **A3. Pin control protocol normalization.** Accept ICMP only for IPv4 and ICMPv6 only for IPv6. Independently change each zero packet port and each endpoint of a full rule interval. Reject every malformed control case. Retain both extremes on TCP and UDP.
- [ ] **A4. Check fragment exclusion.** Derive rejection for a flagged header independently of protocol, addresses and rules. Include an otherwise permitting rule. Require an invalid result even when the caller flags an atomic IPv6 fragment.

| Family | Accepted protocol numbers | Accepted | Unsupported | Rejected when flagged |
| --- | --- | ---: | ---: | ---: |
| 4 | 1, 6, 17 | 3 | 253 | 256 |
| 6 | 6, 17, 58 | 3 | 253 | 256 |

For this table use addresses and packet ports zero, both rule prefixes /0, both port intervals [0, 65535] and a permit action. The first two counts assume no fragment flag. A registry assignment alone does not extend the ACL.

## B. Make the comparison permanent

- [ ] **B1. Exercise every pair.** Adapt the [audit consumer](rfc-audit.md#reproduce-the-audit) to the [existing fixture generator](../control/core_test.go). Check all 512 distinct pairs in Rattle for both validators and repeat header validation with the flag set. Fail on omissions, duplicates or a wrong answer even if the totals agree.
- [ ] **B2. Cross-check Go independently.** Compare [Go protocol names and numbers](../control/network.go) against the same six explicit pairs and Rattle results. Check for duplicate mappings. Use the [pinned IANA snapshot](rfc-audit.md#source-inventory) as provenance. Keep tests offline and independent of a sibling checkout.
- [ ] **B3. Test classification outcomes.** Exercise a valid empty policy, an explicit deny at index zero and a matching permit. For unsupported input require invalidity. For a valid miss require implicit deny and no index. Check the full decision for direct, prepared and indexed [lookups](../src/lib.rt).
- [ ] **B4. Retain whole-list validation.** Append an unsupported predicate after a winner and repeat with the bad slot disabled. Require rejection in classification and audit. A valid disabled slot still advances the original index.

## C. Preserve mapped addresses and original winners

- [ ] **C1. Check conversion in both directions.** Feed Go the dotted and hexadecimal spellings of the same mapped IPv6 address. Require the same 128-bit value and family 6 after a round trip. Show that the plain IPv4 text yields family 4.
- [ ] **C2. Check the ordered example.** Run the example below through Go profile lookup and Rattle direct, prepared, indexed and enabled-slot classification. Compare validity, action and original index. Include a query outside the indexed bucket to check fallback.
- [ ] **C3. Test the mapped prefix boundary.** Check the first and last values in ::ffff:0:0/96 and their immediate IPv6 neighbours. Compare /96 and /128 against Go prefix membership. Keep the plain IPv4 controls separate even when the low 32 bits agree.
- [ ] **C4. Connect the example to checked counts.** Keep rule 0 in both lists, add rule 1 only to the candidate and use empty operator lists. Require one added, unauthorized and violating IPv6 header, five other fields zero and all IPv4 fields zero. Reject a certificate that transfers the addition to IPv4.

### Mapped address example

Use UDP from port 0 to 65535. Rule 0 denies all IPv4 UDP. Rule 1 permits only the exact mapped IPv6 source and destination below with those two singleton ports. Each row uses the same address for source and destination.

| Address | Family | Expected action | Original index |
| --- | ---: | --- | --- |
| `::ffff:192.0.2.1` or `::ffff:c000:201` | 6 | permit | 1 |
| `192.0.2.1` | 4 | deny | 0 |
| `::ffff:192.0.2.2` | 6 | implicit deny | none |

The mapped integer is `281473902969345`. Setting the fragment flag invalidates the header in each row. No implicit unmapping is permitted.

## D. Qualify the Core

- [ ] **D1. Verify a standalone consumer.** Use [check_library.sh](../scripts/check_library.sh) with the public target. Require theorem output, matching executable and verdict bytes and empty verdict axioms. Require an intentionally wrong protocol or winner claim to fail for the expected reason. Retain all earlier clients.
- [ ] **D2. Qualify one source archive.** Confirm changed package inputs and an available version against packages, tags, releases and running or completed jobs before packaging. Pin the source commit, URL and SHA-256 once. Check every member against Git, reject tampering and repeat D1 from those exact bytes without a local Core override.
- [ ] **D3. Record the integration result.** Publish a table of expected and observed values for A–C with the proof and test locations. Explain invalid input versus a valid deny. Require [Engine D](roadmap-v0.0.20.md#d-qualify-the-version-pair) on the same reviewed integration commit. Link the archive pin and E2E receipt. Verify release downloads only following authorized publication.

The proposed tag is `core-v0.0.5`. The historical [Engine 0.0.5](roadmap-v0.0.5.md) has separate versioning. A successful baseline run leaves all proposed items open.
