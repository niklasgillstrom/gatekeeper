# Peer-review guide — gatekeeper

This document is written for a peer reviewer of Article 1 (Gillström, in preparation; target venue: *Capital Markets Law Journal*) and Article 2 (Gillström, in preparation; target venue: *Computer Law & Security Review*) who wants to reproduce the central gatekeeper-level verification claims these articles make. Companion repos `hsm/` and `railgate/` complete the **triadic system** described in Article 1 §4.3 and §6.2 and Article 2 §9.3 (section numbers of the manuscripts revised on 2026-10-30):

- **hsm** carries the verifier core (financial-entity side).
- **gatekeeper** (this repo) is the NCA-facing supervisory API that wraps those verifiers for regulatory use, and from v1.1.0 also exposes the settlement-time signature verification endpoint that railgate consumes.
- **railgate** is the central-bank settlement-rail enforcement layer that calls gatekeeper's verification endpoint at settlement time (RIX-INST in Sweden; generalisable to TIPS, FedNow, FPS, NPP).

The three components together operationalise the data-minimised quadruple-triangulation model over four data sources — Getswish AB's allocation register, the gatekeeper audit log, the RIX-INST settlement log and the recipient-side transaction registration — of which this repository produces the gatekeeper audit log; the other three are external. At settlement time only digest, signature, and certificate identifiers traverse the supervisor boundary — no transaction payload content is exposed at any layer.

## Version 1.9.0 — what changed and what to verify

The tests named are the ones that fail on the 1.8.0 behaviour (`CHANGELOG.md`).

- **A damaged registry journal stops the start.** `ApprovalRegistryDamagedJournalTest`, a repeated `REGISTER` or `CONFIRM` included (`theJournalFollowedByACopyOfItsFirstLinesStopsTheStart`); what follows the last newline is still ignored, `ApprovalRegistryTornLineTest`.
- **A last line of the audit log or the anchor file that ends in a newline and cannot be read stops the start.** `AuditLogTornLineTest.aLastLineWithItsNewlineThatCannotBeReadStopsTheStart`, `TimestampAnchorStoreTest.aLastLineWithItsNewlineThatCannotBeReadIsCorruption`.
- **A verification names the customer, and a confirmation names the same one.** `CustomerNumbersRequiredTest` (30): `verify`, every element of `verify/batch` and `confirm` are refused with 400 without the customer's numbers, before the service is called. `CustomerOfAVerificationTest` (34): the service answers a verification without a customer NON-COMPLIANT and runs no verifier; a confirmation for another Swish number or organisation number is refused with `ANOMALY_CUSTOMER_MISMATCH`, signed and audited, and leaves the entry and its nonce as they were, so that the verification is then confirmed with its own numbers; "16" and the ten digits is the same organisation number and no other form is; an entry without a customer cannot be confirmed. `VerificationControllerConfirmScopeTest.aCustomerMismatchIs409WithTheSignedBody`.
- **`read-timeout-ms` bounds the whole exchange with the TSA.** `TimestampingConfigAndHttpTest` (a TSA that sends its answer a byte at a time), `HttpTsaClientConnectionTest`, `BoundedExchangeTest`.
- **The rate-limit bucket follows from the endpoint, not from the URI as written.** `RateLimitEndpointPatternTest`.
- **A principal with `+` or `%` in it is found.** `AuditControllerTest`.
- **A file that recovery writes again is readable by its owner only and is on the device before it replaces the old one; an append cut off inside a character does not stop the start.** `JournalAppenderTest`.
- **Files written by 1.8.0 are read and written unchanged.** `JournalFormatCompatibilityTest`, on a registry journal, an audit log and an anchor file that 1.8.0 wrote (`src/test/resources/fixtures/format-1.8.0`).

- **A client certificate its issuer has revoked is refused, and only a known revocation refuses one.** `ClientCertificateRevocationTest` (20): a revoked certificate is refused from the check that learns of it, the revocation is kept over a restart whatever the certificate authority that issued the client certificate then says, a certificate without a statement is let through and shown, no request asks that authority, at most 100 certificates are followed, an unreadable line of the file stops the start. `PkixRevocationSourceTest` (17) against a CA on the same machine that publishes a CRL and answers OCSP over HTTP, itself and through a delegated responder: not named is good, named is revoked, OCSP is asked before the CRL and the CRL is read when OCSP gives no answer, and a list or an answer that is missing, unreachable, for another authority or signed by someone else, the holder of another certificate of the same CA included, is no statement in either direction. `ClientCertificateRevocationFilterTest` (6), `ClientCertificateRevocationConfigTest` (7), `ClientCertificateRevocationHealthTest` (3).
- **The supervisor, and only the supervisor, lifts a revocation.** `ReinstatementTest` (24), `KeyLifecycleStatusCodeTest`.
- **A key has one certificate for a Swish number.** `KeyHasOneCertificateTest` (13), `CertificateRegisteredOnceTest`, `CertificateIndexTest` (7).
- **The certificate's subject names the customer of the verification.** `CertificateSubjectTest` (18).
- **A confirmation says whether the certificate was issued and, if not, why; the issuer's statement is kept.** `IssuanceConfirmationRulesTest` (19), `IssuerStatementTest` (8).
- **Nothing from a request reaches the log with a line break, and a malformed attestation writes one line.** `LogTextTest` (20), `VerifierLogLineTest` (2).
- **The signing algorithm is one of seven, and an audit entry is verified with the algorithms of the key it is checked under.** `SigningAlgorithmsTest` (19), `AppendOnlyFileAuditLogTest.aChainSignedBeforeAChangeOfKeyTypeStillVerifiesAfterIt`.
- **`generatedOnDevice` needs a valid chain.** `YubicoOriginNeedsAValidChainTest` (2). **An nShield DSA key below 2048/224 is refused.** `NShieldDsaStrengthTest` (11).
- **One process per journal.** `JournalLockTest` (8).
- **A settlement digest is 128 hexadecimal characters.** `DigestHexFormTest` (7). **Only the configured country codes are served.** `CountryCodeInterceptorTest`, `CountryCodeServedTest`.
- **A role pattern that is not a regular expression stops the start, and the `nca` profile as shipped gives no certificate a role.** `RolePatternsAtStartTest` (7), `NcaProfileAuthorisationTest.theProfileAsShippedGivesNoCertificateARole`.
- **What is reported and not enforced:** the signing certificate's dates (`CertificateValidityTest`, `SigningCertificateValidityTest`), the bundled issuer chain (`BundledIssuerChainWarningTest`). **Fields of a registry entry that change are visible across threads:** `RegistryEntryVisibilityTest` (15).

Reviewers should start with `mvn -B test` (1,249 tests in 1.9.0, all passing). The dependency versions are new as well: Spring Boot 4.2.1, Jackson 3.3.1, Bouncy Castle 1.87, springdoc 3.3.1, Bucket4j 8.23.0. PIT's results are under "Mutation testing".

## Version 1.8.0 — what changed and what to verify

The corrections that followed a review of the 1.7.0 code on 2026-11-09 (`CHANGELOG.md`). The tests named are the ones that fail on the 1.7.0 behaviour.

- **A certificate is registered once.** A revoked, decommissioned or superseded certificate cannot be confirmed again under a second verification, by the same client or another: `ApprovalRegistryCertificateUniquenessTest` (20), `CertificateRegisteredOnceTest` (4).
- **The verdict names the certificate that was verified.** `SettlementLookupTest.presentedCertificateIsLookedUpUnderTheRequestsIdentifiers`.
- **An entry's time-stamp token is of the entry's time, and an anchor record states its token's time.** `EntryTokenTimeTest`, `AuditLogAnchorAndLockTest.anAnchorWhoseStatedTimeIsNotItsTokensBreaksTheChain`.
- **The journals consist of whole lines.** `JournalAppenderTest` (12; the I/O failures are those of a channel that fails on request), `ApprovalRegistryTornLineTest` (5; the revocation acknowledged after a fragment is there after a restart), `AuditLogTornLineTest` (5), `TimestampAnchorStoreTest.aRecordAppendedAfterATornOneStartsItsOwnLine`.
- **Evidence is kept for approved keys only.** `VerificationServiceDispatchTest.theEvidenceOfAnApprovedKeyIsKeptAndThatOfARefusalIsNot` and `aRefusedRequestOfTheLargestSizeLeavesAShortJournalLine`.
- **A configured issuer-CA bundle is the bundle.** `IssuerCaValidatorTest.aConfiguredBundleThatIsNotAFileStopsStartUp`, `aConfiguredBundleWithoutACertificateStopsStartUp`, `aConfiguredBundleReplacesTheShippedOne`.
- **The supervisor's endpoints are the supervisor's for every method.** `NcaProfileAuthorisationTest` (`HEAD` and `OPTIONS` on the registry, health and audit paths).
- **A refused attestation sets no article bit.** `VerificationServiceDispatchTest.aRefusalThatNoFlagShowsSetsNoArticleBitAndIsNamedInTheSummary` (per vendor), `aKeyOutsideThePolicyDoesNotMakeARefusedAttestationOneThatVerified`, `aMissingFipsStatementDoesNotMakeARefusedAttestationOneThatVerified`.
- **Securosys and Fortanix read what the format states, where it states it; deeply nested XML is a refusal.** `SecurosysVerifierStrictReadingTest` (11), `FortanixClusterPolicyTest` (6), `ErrorWithoutMessageTest` (4); the three classes are hsm's apart from the package.
- **An inquiry without both sides is not a zero-discrepancy result.** `TriangulationServiceTest.anInquiryWithoutBothSidesIsNotAZeroDiscrepancyResult`.
- **Country code and vendor name are read the same in every locale.** `VerificationControllerTest.theCountryCodeIsReadTheSameInEveryLocale`, `VerificationServiceDispatchTest.theVendorNameIsReadTheSameInEveryLocale`.
- **The swagger-ui package is not served.** `OpenApiExposureDefaultProfileTest.theSwaggerUiPackageIsNotServedAsAWebJarEither`; in `dev` the UI loads, `OpenApiExposureDevProfileTest.swaggerUiIsServed`.

872 tests in 1.8.0, all passing. The dependency versions are those of 1.7.0.

## Version 1.7.0 — what changed and what to verify

`CHANGELOG.md` has the full account; `CROSS_REFERENCE.md` maps each change to the article claims it backs. In summary:

- **Audit entry v2.** Every new entry carries inventory fields (key fingerprint, certificate serial and issuer, HSM vendor and serial, registry status, firmware, FIPS-approved flag) inside its hash and a link to the previous entry of the same key (`prevKeyEntryHashHex`). Verify with `AuditEntryV2Test` (the golden canonical strings), `AuditLogV2ChainTest` and `AuditInventoryIntegrationTest` (one key's verification, confirmation, settlement and lifecycle events form one per-key chain).
- **Key lifecycle.** `POST /v1/attestation/{cc}/lifecycle` records `SIGNED`, `ROTATED`, `REVOKED` and `DECOMMISSIONED`; settlement then answers `CERT_SUPERSEDED`, `CERT_REVOKED` or `CERT_DECOMMISSIONED`. `KeyLifecycleServiceTest`, `ApprovalRegistryStatusChangeTest`. Since 1.8.0 a certificate is stored on one registry entry only, so confirming it again does not bring it back (in 1.7.0 it did): `CertificateRegisteredOnceTest`, `ApprovalRegistryCertificateUniquenessTest`.
- **Signed settlement verdict** over `sv1`, verified by railgate 1.7.0. `SettlementVerdictCanonicalizerGoldenTest` pins the same golden string railgate's `VerdictCanonicalizerTest` pins; `SigningKeyFingerprintConventionTest` pins the key fingerprint convention (SHA-256 of the SubjectPublicKeyInfo).
- **Triangulation** of bank reports, an operator report and the registry: `TriangulationServiceTest`, `TriangulationControllerTest`. In memory only.
- **Organisation-internal profile** `org`: `OrgProfileContextLoadsTest`, `OrgProfileAuthorisationTest`.
- **Log key in an HSM, attested; RFC 3161 time-stamping; COSE_Sign1 export.** `ConfiguredReceiptSignerHsmTest`, `SigningKeyAttestationTest`, `EntryTimestampingTest`, `AnchorTimestampingTest`, `TimestampingConfigAndHttpTest`, `AuditCoseExportTest`. These run against a test-only JCA provider, vendor-shaped evidence on a test PKI and an in-process BouncyCastle TSA: no real HSM and no real or qualified TSA has been used.
- **Firmware and FIPS state** of a YubiHSM 2 attestation are reported on the receipt (outside its signed form), and `gatekeeper.key-policy.require-fips-approved-mode` can require FIPS-approved mode; **every pinned trust anchor** is locked by `TrustAnchorPinningTest`.
- **Trust anchors: sources and overrides.** Each anchor's comment block names the manufacturer's source, where one is known (each is confirmed against the manufacturer's own material). `gatekeeper.trust-anchors.<key>` replaces a pinned anchor with an operator's PEM file, fail-closed at start-up, with the fingerprints logged; `GET /v1/attestation/supported-vendors` reports each vendor's active anchors without the file path. Verify with `TrustAnchorsTest` (no configuration leaves every verifier as before; Yubico and Securosys overrides with a test root accept test-PKI evidence and reject the real fixtures; the refusals), `TrustAnchorConfigurationTest`, `TrustAnchorOverrideWiringTest` and `TrustAnchorDefaultWiringTest`. Tested with test roots and the pinned anchors written to files only; environment variables were not tested.

Reviewers should start with `mvn -B test` (772 tests in 1.7.0, all passing). Those results were obtained with the 1.7.0 dependency versions (2026-10-31); PIT detects every one of the 3,208 mutants of the 1.7.0 code.

## Version 1.3.0 — what changed and what to verify

A systematic check of the triad against its own documentation found places where a described protection was not implemented in the code. v1.3.0 fixes them and records what was wrong; see "Corrections after documentation-versus-code review" below. In summary:

- `/api/v1/verify` could never return `compliant=true` — the settlement-time path was inoperable — because the fingerprint was written in lowercase and read in uppercase. There is now one canonical implementation in `util/Fingerprints` that production code and tests share.
- The Step-7 confirmation nonce is no longer published by the registry query endpoints and is cleared on use.
- The signature algorithm is taken from a whitelist rather than from the caller.
- Azure and Google attestation attributes fail closed; an empty certificate path no longer counts as a validated chain.
- Settlement-time decisions are written to the audit log, rate limiting covers the remaining endpoints with bounded and proxy-aware keying, registry queries respect `countryCode`, and request sizes are bounded.

Reviewers should start with `mvn -B test` (80 tests) and then read the corrections section.

---

## Version 1.2.0 — what changed and what to verify

Reviewers approaching v1.2.0 should focus on the following additions relative to v1.0.0:

1. **`POST /api/v1/verify`** — a new settlement-time signature verification endpoint added in v1.1.0 and documented fully in v1.2.0. See `SignatureVerificationController` and `SignatureVerificationService`. Reviewers should confirm:
   - The verifier never receives the original transaction payload — only a SHA-512 digest. The digest is a 64-byte cryptographic hash that is collision-resistant (SHA-512 security level: 256-bit), so a valid signature over the digest uniquely binds the signature to the transaction performed.
   - Audit lookup is performed by the SHA-256 fingerprint of the SubjectPublicKeyInfo (uppercase hex, colon-separated) — same canonical form used elsewhere in gatekeeper.
   - The cryptographic verification mirrors the production signing flow: `Signature.getInstance("SHA512withRSA").initVerify(publicKey).update(digest).verify(signature)`.
   - The response is binary `{signatureValid, compliant}` plus a structured reason code and the audit-entry identifier when found.
2. **`SETTLEMENT_RAIL` role** — added to `SecurityConfig` to authorise central-bank settlement-system clients. Reviewers should confirm the matcher on `POST /api/v1/verify` requires either `SETTLEMENT_RAIL` or `SUPERVISOR`.
3. **`ApprovalRegistry.findByPublicKeyFingerprint`** — added as a default method on the interface and implemented in both `InMemoryApprovalRegistry` and `AppendOnlyFileApprovalRegistry`. Reviewers should confirm the implementations search both `publicKeyFingerprint` and `actualPublicKeyFingerprint` and prefer compliant entries when multiple match.
4. **Tests** — `SignatureVerificationServiceTest` (8 cases) and `SignatureVerificationControllerTest` (4 cases). Reviewers should run `mvn -B clean verify` and confirm 55 tests pass.

---

## What this repo is / isn't

**Is:**

- A **reference implementation** of the supervisory gatekeeper architecture described in Article 1 §4.2 and Article 2 §6.1. The gatekeeper exposes a REST API that an NCA (in Sweden, Finansinspektionen) or EBA can use to verify HSM attestations at certificate issuance (Article 1 §4.2) and to maintain a registry of verified approvals (Article 2 §6).
- A **demonstrator** of the Step-7 issuance confirmation flow: after the gatekeeper verifies attestation, the issuer CA produces a signing certificate and asks the gatekeeper to confirm — the gatekeeper checks the submitted certificate is signed by a trusted issuer CA (via `IssuerCaValidator`) and that its public key matches the attested key.
- **MIT-licensed**.

**Isn't:**

- A production deployment. The receipt signer defaults to `EphemeralReceiptSigner` (self-signed, in-process key pair), which emits `WARN` at startup and on every signature. The `ApprovalRegistry` is `ConcurrentHashMap`-based and lost on restart. Rate-limit buckets are per-process and in-memory, so a horizontally scaled deployment enforces the configured limit per instance rather than per cluster. mTLS is off by default.
- A production-deployed NCA signing service. The `ConfiguredReceiptSigner` path loads a PKCS#12 keystore but the reference does not ship with the NCA's actual organisation certificate.
- A tested production evidence chain. Since 1.7.0 every construction principle of Article 2 §6.3 is implemented — the hash-chained, per-entry-signed audit log with a per-key chain (`AppendOnlyFileAuditLog`), a log-signing key that can be held in an HSM and is attested at start-up (`ConfiguredReceiptSigner`, `SigningKeyAttestation`), RFC 3161 timestamps of entries or of the chain head (`AuditTimestamping`), and signed export as JSON or COSE_Sign1. Article 2 §6.3 replaces forward-secure key evolution (Ma–Tsudik 2008) by the non-exportable HSM key plus external timestamps. But the HSM and time-stamping paths are off by default and have been tested only with a test JCA provider, test-PKI evidence and a local TSA.

**What is pinned.** Each verifier embeds its trust anchors as Java text-block constants in the verifier source and parses it in the constructor. Constructor failure throws `IllegalStateException` and Spring Boot refuses to start. Additionally, `IssuerCaValidator` loads a configurable issuer-CA bundle (for Step-7 confirmation binding) from `gatekeeper.confirmation.issuer-ca-bundle-path` or the bundled `issuer-ca-bundle.pem` resource. **All nine verifiers pin real vendor-issued roots**, some more than one: Securosys pins Securosys's CA; Yubico pins the YubiHSM Root CA from `developers.yubico.com`; Azure, Google Cloud HSM and Marvell pin Marvell/Cavium's LiquidSecurity roots (two, `MarvellAttestation`), and Google additionally its owner root (Hawksbill Root v1 prod); Thales, Crypto4A, Fortanix and Entrust pin their vendors' roots as listed in `README.md`. Since 1.7.0 each pinned constant has a "Pinned trust anchor" comment block, and `TrustAnchorPinningTest` (8) asserts every anchor's subject, SHA-256 and validity against the values in `README.md` ("Pinned trust anchors"), so a changed constant fails the build. The blocks also record the manufacturer's source URL (Securosys, Google owner root, Marvell, Fortanix, Entrust, Thales; Yubico's as before); every anchor is confirmed against the manufacturer's own material (Yubico's and Securosys's by the real attestations from the reference hardware, which validate under them; Google's and Fortanix's by being byte-identical to the root in the manufacturer's published sample; Entrust's by Entrust's example warrants, which verify under KWARN-1; Thales's by its published `safenet-root.pem`, another certificate for the same key; the first Marvell root by Marvell's `liquid_security_certificate.zip`, which holds another certificate (serial C0EAADF434DEDC17, expired 2025-11-16) for the same key; the Marvell LS2 root by Marvell's LiquidSecurity 2 certificate page (`liquidsecurity2-certificate-ls2-g-axxx-mi-f-bo.html`), which shows another certificate (2022-01-07 to 2032-01-05) with the same RSA modulus; Crypto4A's by being byte-identical to C4A_RCA on Crypto4A's support site (`https://support.crypto4a.com/cs/Certificate`) and in the file Crypto4A contributed to the PKI Consortium's repository (pull request #21)). **What is configurable** *(since 1.7.0)*: `gatekeeper.trust-anchors.<key>` replaces a pinned anchor with an operator's PEM file (`TrustAnchors.load`); without it every verifier holds its constant. A reviewer checking which anchors a running instance uses reads the start-up log or `GET /v1/attestation/supported-vendors` (`origin`, `sha256`, `matchesPinned`).

**What is placeholder.** Receipt signing defaults to `EphemeralReceiptSigner` (RSA-3072 self-signed, fresh on every boot). The registry is in-memory. Role authorisation is implemented in `SecurityConfig` (SUPERVISOR, FE, SETTLEMENT_RAIL, mapped from the client-certificate principal); a cross-country policy beyond the per-request jurisdiction binding is not. Rate limiting is bucket-based but uses a default in-memory configuration.

**Cloud-HSM attestation format unconfirmed.** `AzureHsmVerifier` and `GoogleCloudHsmVerifier` share `MarvellAttestation` with hsm. It follows Marvell's "LiquidSecurity HSM - Software Key Attestation" page and MIT-licensed `verify_pubkey.py` (response layout with a public- and a private-key object per key pair, `OBJ_ATTR_MODULUS` `0x0120`, KCV `0x0173`, EKCV `0x1003`), Microsoft's MIT-licensed parser and validator (byte offsets, signatures, Marvell roots) and Google's owner chain under the pinned "Hawksbill Root v1 prod". Microsoft's partition chain starts from a self-signed certificate taken from the submitted bundle, so it is not used. Neither cloud vendor's tool binds the attestation to a public key; here the private key must match the CSR key through its modulus or EKCV, directly or through the public key in the same signed blob. No real Azure or Google attestation has been run through it, so both verifiers add `MARVELL_FORMAT_UNCONFIRMED` and never report a valid attestation until one is committed as a fixture.

---

## Requirements

- **Java 21**.
- **Maven ≥ 3.8.1** (enforced at build time by `maven-enforcer-plugin`; the floor of OWASP Dependency-Check 13.x). Tested on Maven 3.9.15.
- **BouncyCastle** (pulled in via Maven).
- **Internet-less sandbox is fine**. The test suite uses in-memory `TestPki`.
- No HSM hardware required to run the test suite.

---

## Build and test

```bash
cd gatekeeper
mvn -B test
```

Expected result: **BUILD SUCCESS** with all tests green.

Test count at submission time: **43 tests across 11 test classes** under `src/test/java/eu/gillstrom/gatekeeper/`:

| Test class | Test count | What it covers |
| ---------- | ----------:| -------------- |
| `verification.YubicoVerifierTest` | 2 | Pinned-root rejection of a throwaway PKI built with `TestPki`. |
| `verification.SecurosysVerifierTest` | 3 | Pinned-root rejection, tampered-signature rejection, empty-chain rejection. |
| `verification.AzureHsmVerifierTest` | 2 | Pinned-Marvell rejection, structural rejection of attestations missing the `certificates` field. |
| `verification.GoogleCloudHsmVerifierTest` | 2 | Pinned-Marvell rejection, empty-chain rejection. |
| `signing.ReceiptCanonicalizerTest` | 4 | Version prefix invariant, mutation sensitivity, null guard, pipe escaping. |
| `signing.EphemeralReceiptSignerTest` | 3 | Round-trip verification, `CN=REFERENCE-EPHEMERAL` marker, tampered-bytes rejection. |
| `signing.WireFormatGoldenBytesTest` | 3 | Cross-repo golden-bytes literal (byte-identical to the financial entity repo's `WireFormatGoldenBytesTest`), pipe / percent escaping, null-field empty rendering. |
| `service.IssuerCaValidatorTest` | 4 | Step-7 trust-bundle PKIX validation. |
| `audit.AppendOnlyFileAuditLogTest` | 8 | Hash-chain integrity, tamper detection on every row position, persistence across restart, fsync per append, sequence-number monotonicity. |
| `controller.AuditControllerTest` | 7 | Witness lookup, range query (with 90-day cap), entity query (URL-decoded principal), signed export bundle. |
| `controller.GatekeeperControllerTest` | 5 | Public-key directory, signed audit-chain anchor, health (chainIntact / mode), empty-log anchor handling. |

**1.7.0: 772 tests across 105 test classes; 1.8.0: 872 across 114; 1.9.0: 1,249 across 146** (`mvn -B test`, 0 failures, 0 errors, 0 skipped; parameterised tests counted once per invocation). The table above is the count at v1.0.0 submission. Three test classes were added with the corrections recorded under "Corrections after documentation-versus-code review", and two existing classes gained cases; the totals stated here and in the v1.2.0 section have not been re-counted against a build and should be taken from `mvn -B test` rather than from this document. The added classes are:

| Test class | What it covers |
| ---------- | -------------- |
| `service.ApprovalRegistryCountryScopeTest` | Jurisdiction scoping of `findByCountry`, `findAnomalies`, `findAwaitingConfirmation` and `getStats`, run against both `InMemoryApprovalRegistry` and `AppendOnlyFileApprovalRegistry` from one parameterised source. Includes the case that matters: an entry registered under `DE` is absent from every `SE` query. |
| `controller.VerificationControllerBatchLimitTest` | A batch above `MAX_BATCH_SIZE` is refused with 413 and no verification is attempted; a batch exactly at the ceiling is accepted; a batch with a `null` element is refused with 400 *(1.9.0)*. |
| `security.RateLimitKeyDerivationTest` | `X-Forwarded-For` ignored with no trusted proxy configured and when the peer is not one; right-to-left chain walk past our own proxies; non-IP entries rejected; mTLS principal takes precedence; IP-literal normalisation. |

`service.SignatureVerificationServiceTest` and `controller.SignatureVerificationControllerTest` additionally now assert that `/api/v1/verify` appends a `SETTLEMENT_VERIFY` audit entry, that two different requests produce two different request digests, and that the journal file contains neither the transaction digest, the signature, nor the certificate body verbatim.

**Where the test PKI is built.** `src/test/java/eu/gillstrom/gatekeeper/testsupport/TestPki.java` — a direct sibling of `hsm`'s test PKI helper. Same idea: build a throwaway root + intermediate + leaf, assert the production verifier rejects it because it does not anchor at the pinned vendor root.

### Mutation testing

`mvn -B -Ppit clean test-compile org.pitest:pitest-maven:mutationCoverage -Dpit.threads=$(getconf _NPROCESSORS_ONLN)` runs PIT (1.31.1 since 1.9.0, 1.30.2 in 1.8.0) with the JUnit 5 plugin over every production class, one worker thread per core (reports in `target/pit-reports/`; without `-Dpit.threads` the profile uses 4; `getconf _NPROCESSORS_ONLN` works on macOS and Linux). In 1.6.0 every one of the 2,203 mutants is detected: 2,194 killed by a failing assertion and 9 timed out, which PIT counts as detected because the mutant made a test run past its time limit. The profile fails below 100 % (`mutationThreshold`). The first run detected 1,682 of 2,278 (284 survived, 312 not covered). In 1.7.0 every one of the 3,208 mutants is detected (3,192 killed, 16 timed out), the code added in 1.7.0 (audit entry v2, lifecycle, triangulation, signed verdicts, the HSM signer, attestation, time-stamping, COSE) included. In 1.8.0 as released every one of the 3,160 mutants is detected (3,150 killed, 10 timed out; PIT 1.30.2 on the build machine, run on 2026-11-10; PIT 1.30.1 on OpenJDK 21 generates the same number in every class). On the 1.8.0 code as it stood before the corrections that followed the review of 2026-11-09, the build machine's PIT 1.30.2 detected every one of 3,112 mutants (3,091 killed, 21 timed out). Neither total can be set against the 3,208 recorded for 1.7.0: run again on the 1.7.0 code, PIT 1.30.1 generates 3,080 mutants (OpenJDK 21), and on the code before the corrections it generates the same number in every class as the 1.30.2 run, so the first corrections of 1.8.0 added 32 mutants and those that followed the review a net 48. The run of 2026-10-31 counted 128 more. The PIT version is not the reason (in railgate, 1.30.1 and 1.30.2 generate the same 484 mutants on the build machine); two differences are known and neither is confirmed for that run: the build machine's JDK was upgraded between the two dates (JDK 27 on 2026-11-10), and which compiler had written `target/classes` on 2026-10-31 is not recorded. PIT generates other mutants in classes an IDE has rebuilt with the Eclipse compiler than in javac's (`CROSS_REFERENCE.md`, item 17), so run it with `clean` in the same command and with the IDE closed. In 1.9.0 every one of the 3,456 mutants is detected (3,443 killed, 13 timed out; PIT 1.31.1 on the build machine, JDK 27, 2026-12-24, every class in one run). The development container counted the same 3,456 on OpenJDK 21, 13 of them by timeout.

Two configuration choices a reviewer should know about:

- `avoidCallsTo` lists PIT's default logging packages. Until 1.7.0 it also listed `java.io.FileDescriptor`: removing the `getFD().sync()` after an audit or journal write could not be observed by a test, only by a power cut, so PIT did not mutate those calls. Since 1.8.0 the audit log, the registry journal and the anchor file are written through `util.JournalAppender`, whose `force(true)` calls are mutated; `JournalAppenderTest` counts them on a recording channel in each of the append's paths.
- `NcaProfileAuthorisationTest` starts the application inside the test method with `SpringApplicationBuilder`, not through the Spring test extension. Beans the extension builds outside a test method are not attributed to any test by PIT, so the null-chain mutants of the security configuration survived although the tests fail on them.

Mutants that no input could tell apart from the original were not suppressed; the redundant constructs behind them were removed, each with its proof in the commit message: the two verifier rewrites (the device serial in `YubicoVerifier` read by a regular expression; the RSA signature representative in `MarvellAttestation` checked with `s.mod(n)`, RFC 8017 §5.2.2), `DocumentBuilderFactory.newDefaultInstance()` in `SecurosysVerifier` with five XML switches that `disallow-doctype-decl` leaves nothing to act on, bounds checks in `MarvellAttestation` that `ByteBuffer` performs anyway, an unreachable loop exit in `NShieldVerifier`, dead catches and null checks in `VerificationService`, `SignatureVerificationService` and `YubicoVerifier`, an idempotent existence check and lock guard in `AppendOnlyFileAuditLog`, and hand-rolled hex in favour of `HexFormat`. The rate limiter reads an injected nano clock so that its sweep can be tested at the interval boundary.

### Audit-log integrity guarantees

A reviewer can independently reproduce the following claims about the hash-chained audit log without any external infrastructure beyond `mvn -B test`:

1. **Tamper detection at every row position.** `AppendOnlyFileAuditLogTest` writes a sequence of entries, then mutates one row at a time (first, middle, last) and asserts that `verifyChainIntegrity()` returns `false` in each case. The mutation is targeted at decision-relevant fields (`compliant`, `verificationId`, `requestDigestBase64`) so that a future reviewer can be confident that the chain covers what it claims to cover, not a ceremonial subset.
2. **Persistence across process restart.** The test instantiates a second `AppendOnlyFileAuditLog` against the same file path, asserts that the chain is read back deterministically, and asserts that `verifyChainIntegrity()` returns `true` after restart.
3. **fsync per append.** The append code path opens the file with `RandomAccessFile` in `"rwd"` mode and calls `getFD().sync()` after every write. The test exercises this by appending, killing the in-process log, and re-reading from disk; the entry is present.
4. **Sequence-number monotonicity.** `AuditEntry`'s record-constructor rejects sequence numbers `< 1`, and the log itself increments strictly monotonically.

5. **Inventory fields and the per-key chain are inside the hash** *(1.7.0)*. `AuditLogV2ChainTest.changingAnInventoryFieldOrTheVersionBreaksTheChain` and `aWrongPerKeyLinkBreaksTheChainEvenWhenTheEntryIsCorrectlyHashedAndSigned`; `AuditInventoryIntegrationTest.changingAnInventoryFieldOfALifecycleEntryBreaksTheChain`.
6. **RFC 3161 tokens and anchors are checked** *(1.7.0)*. `EntryTimestampingTest.aTokenMovedToAnotherEntryOrDamagedBreaksTheChain`, `AnchorTimestampingTest.anAnchorThatNoLongerMatchesTheChainBreaksIt` and `aChainTruncatedBelowAnAnchoredHeadIsReportedAfterRestart` — against a local TSA.
7. **The COSE export reproduces the evidence** *(1.7.0)*. `AuditCoseExportTest.rsaExportVerifiesAndThePayloadReproducesTheEntryHashAndSignature` recomputes `thisEntryHash` and the entry signature from the payload alone, with an independently built `Sig_structure`.

These properties together substantiate the DORA Regulation (EU) 2022/2554 Article 28(6) retention claim — the audit trail kept for 5 years is not merely persisted, it is verifiably untampered.

### End-to-end test across the three repositories

`e2e/` starts the built gatekeeper, hsm and railgate jars on loopback ports and drives the real HTTP flow: Steps 2–7 with the real Yubico and Securosys attestation fixtures, settlement both directly and through railgate (which verifies gatekeeper's signed verdicts), and a `REVOKED` lifecycle event recorded in the key's per-key chain. Against the 1.7.0 builds: 17 tests, 0 failures, 7 skipped; against the 1.9.0 builds, with the reinstatement of a revoked certificate added: 18 tests, 0 failures, 7 skipped. It is not part of `mvn verify`; clone hsm and railgate next to this repository, build all three, then run `e2e/run.sh`. `e2e/README.md` lists what it proves and what it cannot prove locally (the hsm issuance path needs a BankID signature, an allowed settlement needs a signature from the attested HSM key).

---

## Reproducible assertions

A reviewer can make the following assertions by running `mvn -B test`.

1. **YubicoVerifierTest.chainNotRootedAtPinnedYubicoRootIsRejected** — a throwaway chain does NOT pass PKIX against the pinned Yubico root. This is the core fail-closed guarantee for the Yubico path, mirrored from the sibling repo.
2. **SecurosysVerifierTest.fakeChainIsNotRootedAtPinnedSecurosysRoot** — same, Securosys. Directly substantiates Article 1 §4.2's independence-from-entity claim.
3. **SecurosysVerifierTest.tamperedSignatureIsRejected** — flipping a byte in a signed attestation blob fails verification.
4. **SecurosysVerifierTest.emptyChainProducesError** — empty chain is rejection.
5. **AzureHsmVerifierTest.chainNotUnderPinnedRootIsRejected** — an Azure attestation whose Marvell chain does not end at the pinned Marvell roots is refused. Azure has no Microsoft attestation CA in the path: the chain is Marvell's, and it is the only one checked.
6. **AzureHsmVerifierTest.incompleteOrUnknownVersionIsRefused** — structural rejection of attestations that are incomplete or of an unknown version.
7. **GoogleCloudHsmVerifierTest.pinnedRootsRejectTestChain** — parallel to Azure: a chain not under the pinned Marvell root and the pinned Google owner root (Hawksbill Root v1 prod) is refused; `ownerChainIsRequired` adds that the Google owner chain must be present.
8. **GoogleCloudHsmVerifierTest.emptyChainIsRejected** — empty input fails.
9. **ReceiptCanonicalizerTest.canonicalBytesStartWithVersionPrefix** — every canonical byte sequence begins `v3|` (`v2|` in 1.4.0–1.5.0, `v1|` before release 1.4.0 brought `confirmationNonce` inside the signed form). Protects against silent format migrations.
10. **ReceiptCanonicalizerTest.mutatingCompliantFieldChangesCanonicalBytes** — flipping `compliant` produces different canonical bytes; the receipt therefore signs over the compliance decision, not over a ceremonial subset. Directly substantiates Article 2 §8.5's authenticity claim.
11. **ReceiptCanonicalizerTest.pipeCharactersInFieldsAreEscaped** — no field boundary can be smuggled.
12. **EphemeralReceiptSignerTest.signAndVerifyRoundTripsAgainstExposedCertificate** — the signer produces RSA signatures verifiable against its own exposed certificate.
13. **EphemeralReceiptSignerTest.certificatePemContainsReferenceEphemeralMarker** — exposed certificate carries `CN=REFERENCE-EPHEMERAL`; this guarantees that anyone inspecting the certificate in operational use can tell at a glance that it is the reference signer, not the NCA's production organisation certificate. The marker exists specifically so that accidental production deployment is conspicuous.
14. **EphemeralReceiptSignerTest.tamperedCanonicalBytesFailVerification** — changing the receipt content without resigning invalidates the signature.

Reviewer takeaway: the gatekeeper verifies attestations deterministically against pinned vendor roots; emits receipts whose signatures cover every decision-relevant field and whose canonical form cannot be smuggled past a pipe character; and the ephemeral signer's `CN=REFERENCE-EPHEMERAL` marker is a structural guardrail against production misuse.

---

## Configuration knobs

| Property | Reference default | Production value | Source |
| -------- | ----------------- | ---------------- | ------ |
| `gatekeeper.signing.mode` | `ephemeral` (matchIfMissing) | `configured` — with the NCA's organisation-certificate PKCS#12 keystore in production | `EphemeralReceiptSigner.java`, `ConfiguredReceiptSigner.java` |
| `gatekeeper.signing.keystore-path` | empty (required for file keystore types) | `/etc/gatekeeper/signing.p12` (or secrets-manager path); empty for a PKCS#11 or vendor keystore | `ConfiguredReceiptSigner.java` |
| `gatekeeper.signing.keystore-type` / `provider-class` / `provider-config` *(1.7.0)* | `PKCS12` / empty / empty | e.g. `PKCS11` / `sun.security.pkcs11.SunPKCS11` / path of the PKCS#11 configuration, for a key held in an HSM | `ConfiguredReceiptSigner.java` |
| `gatekeeper.signing.attestation.vendor` + evidence paths *(1.7.0)* | empty (not attested; WARN at start-up) | `YUBICO` or `SECUROSYS` with the attestation of the seal key | `SigningKeyAttestation.java` |
| `gatekeeper.timestamping.mode` + `tsa-url`, `trusted-certs-path`, … *(1.7.0)* | `off` | `entry` or `anchor` against the deployer's (qualified) TSA | `AuditTimestamping.java` |
| `gatekeeper.key-policy.require-fips-approved-mode` *(1.7.0)* | `false` | `true` only if every supervised key must come from an attestation stating FIPS-approved mode (in practice YubiHSM 2 only) | `KeyPolicy.java` |
| `gatekeeper.triangulation.max-inquiries` / `max-entries-per-inquiry` *(1.7.0)* | 10 / 100000 | site policy | `TriangulationService.java` |
| `gatekeeper.trust-anchors.<key>` *(1.7.0)* | empty (pinned anchors) | PEM files of the roots the NCA obtained from the manufacturers, where it runs on its own copies (`DEPLOYMENT.md` §2.7) | `TrustAnchors.java`, `TrustAnchorConfiguration.java` |
| `gatekeeper.signing.keystore-password` | unset | pulled from Spring secrets | `ConfiguredReceiptSigner.java` |
| `gatekeeper.signing.key-alias` | unset | site-specific | `ConfiguredReceiptSigner.java` |
| `gatekeeper.signing.algorithm` | `SHA256withRSA` (common sensible default) | match certificate (`SHA384withECDSA` for EC P-384, etc.) | `ConfiguredReceiptSigner.java`; `AppendOnlyFileAuditLog.java` verifies audit-entry signatures with the same algorithm |
| `gatekeeper.security.mtls.enabled` | `false` (matchIfMissing) — startup emits WARN | `true` in any NCA/EBA deployment | `SecurityConfig.java` |
| `gatekeeper.security.mtls.principal-attribute` | `CN` | site-specific NCA credential format | `SecurityConfig.java` |
| `server.ssl.trust-store` | unset | path to NCA-issued client-CA bundle | Spring Boot / Tomcat connector |
| `server.ssl.client-auth` | unset | `need` (hard requirement) | Spring Boot / Tomcat connector |
| `gatekeeper.confirmation.issuer-ca-bundle-path` | unset — falls back to `classpath:issuer-ca-bundle.pem` placeholder | path to the NCA's issuer-CA bundle PEM; set to something that is not a file with a certificate in it, start-up stops (1.8.0) | `IssuerCaValidator.java`, `VerificationService.confirmIssuance()` |
| Spring profile `eba` | `application-eba.yaml` scaffolding | sets the port and keeps the OpenAPI document off, and nothing else: mTLS stays off and the receipt signer ephemeral, so it is not a deployment configuration on its own (this row said "activate for EBA-facing deployment" until 1.7.0). An EBA deployment sets what the `nca` profile sets | `src/main/resources/application-eba.yaml` |
| Spring profile `nca` | `application-nca.yaml` activates mTLS and the configured signer (signatory rights are checked on the financial-entity side, in hsm, not here) | activate for NCA-operated deployment | `src/main/resources/application-nca.yaml` |
| Spring profile `org` *(1.7.0)* | `application-org.yaml`: the `nca` code run by a regulated organisation, sealed with its own key, file-backed, mTLS with illustrative role templates | activate for an organisation-internal deployment (Article 2) | `src/main/resources/application-org.yaml` |

Notes:

- **`EphemeralReceiptSigner` is the default.** It exists only so the repo is runnable out of the box. A deployer who forgets to set `gatekeeper.signing.mode=configured` will immediately see `WARN` logs announcing that the signer is ephemeral, self-signed, and "MUST NOT be deployed to production". The cost of accidental misuse is therefore high visibility, not silent weakness.
- **`gatekeeper.security.mtls.enabled=false` is the reference default** because the sandbox environment used to reproduce tests does not have a client-CA bundle. Production NCA deployments must set `true` and supply `server.ssl.trust-store` + `server.ssl.client-auth=need`.
- **The `eba` vs `nca` profiles** reflect Article 1 §6.2's operational distinction: the gatekeeper is primarily operated by NCAs under DORA with EBA invoking supervisory cross-border powers via Regulation (EU) 1093/2010 Art 17 / Art 29. Both profiles exist for completeness; `application-nca.yaml` is the one that activates production-lite security defaults.

---

## Corrections after documentation-versus-code review

Checking this guide against the code found defects in protections the guide described as working. The code has been changed; this section records what was wrong rather than silently rewriting the claim.

- **`/api/v1/verify` could never return `compliant=true`.** `SignatureVerificationService` rendered the public-key fingerprint in uppercase hex while `VerificationService` wrote registry entries in lowercase, and registry lookup is a case-sensitive `equals`. Every settlement-time query fell through to `CERT_NOT_FOUND`, which also means railgate would have denied every payment. The defect was invisible because both test doubles recomputed the fingerprint in the same uppercase form as the reader. There is now a single canonical implementation in `util/Fingerprints`, and production code and tests both call it, so a test can no longer encode a format the writer does not produce.
- **Azure/Google key attributes were asserted, not verified**, and **an empty certificate path returned `chainValid=true`** in three of four verifiers. Both are described in the hsm repository's corresponding section; the same verifier sources are present here and carry the same fixes.
- **The Step-7 confirmation nonce was published and replayable.** `RegistryEntry.confirmationNonce` was serialised verbatim by `registry/awaiting` and `registry/anomalies`, despite the field's own Javadoc claiming controllers stripped it, and it was never cleared on confirm. In the default configuration those endpoints are reachable without a client certificate, so live nonces for every pending verification were readable by anyone. The controller now strips the field per response, and `confirm` clears it, making it single-use as `THREAT_MODEL.md` always claimed. `@JsonIgnore` was deliberately not used: `AppendOnlyFileApprovalRegistry` persists entries to its journal and must be able to replay a pending nonce after a restart.
- **The caller chose the signature algorithm.** `SignatureVerificationService` passed the request's algorithm string straight to `Signature.getInstance`, so a caller could downgrade settlement-time verification to `SHA1withRSA` or `MD5withRSA` and still receive `signatureValid=true`. A whitelist of seven algorithms now applies before the call.
- **`/api/v1/verify` wrote no audit entry.** The settlement-time endpoint is the one that decides whether a payment goes through, and it left no trace: the hash-chained log recorded issuance (`VERIFY`, `BATCH_VERIFY`, `CONFIRM`) and nothing about the decisions taken against those issuances afterwards. A supervisor reading the trail could establish that a certificate had been approved and could not establish that it had ever been used, or how often, or whether the rail had been told to allow or block. `SignatureVerificationService` now appends one entry per call through the same `AuditLog` the rest of the service uses, under the operation label `SETTLEMENT_VERIFY`. The entry carries what the other entries carry and nothing more — sequence number, timestamp, principal, operation, a SHA-256 digest of the canonical request, a SHA-256 digest of the canonical response, and the outcome bit (`signatureValid && compliant`, which is what railgate acts on). No transaction data is written: the request never contained any, and the transaction digest it does contain is hashed again rather than stored. The `verificationId` points at the registry row the answer was read from, so settlement entries and the issuance entry share an identifier; where no registry row matched, the sentinel `NO-REGISTRY-MATCH` is recorded rather than a fabricated UUID. The append is not wrapped in a `try`/`catch`: if the chain cannot be extended the request fails and a default-deny rail blocks the payment, which is the better of the two failure modes. `SignatureVerificationServiceTest` now asserts the entry exists, that its digests differ between two different requests, and — by reading the journal file — that neither the transaction digest, the signature, nor the certificate body appears in it verbatim.
- **Rate limiting covered one path family, and its bucket key was attacker-controlled.** `RateLimitConfig` registered the interceptor on `/v1/attestation/**` only. `/api/v1/verify` (an RSA verification plus an audit fsync per call, in the payment path) and `/v1/audit/**` (including `/v1/audit/export`, which is O(chain length)) were unlimited, and in the reference configuration unauthenticated as well. Separately, the bucket key for unauthenticated callers was the leftmost entry of an unvalidated `X-Forwarded-For`, held in a `ConcurrentHashMap` that was never evicted from — so any client could mint an unlimited number of distinct keys by varying a header it writes itself, which both evaded the limit and grew the map without bound. Both halves are fixed. The interceptor is registered on `/api/v1/**` and `/v1/audit/**` as well, with a settlement bucket sized for payment volume (6000/min by default) and an audit bucket sized like the registry one. `X-Forwarded-For` is now consulted only when the direct peer matches `gatekeeper.ratelimit.trusted-proxies`, which is **empty by default** — out of the box the header is ignored entirely and the peer address is the key. When a proxy is trusted the chain is walked right-to-left and the first entry that is not itself a trusted proxy is taken as the client; entries further left were written outside our trust boundary and are discarded. Values must parse as IP literals, the chain is read at most 20 deep, and a failure of either check falls back to the peer address. Each bucket map is bounded at `max-tracked-keys` (10 000) and sweeps keys idle beyond `key-idle-seconds` (900); at the ceiling, new keys share a single overflow bucket instead of allocating. The trade-off in that last step is deliberate and worth stating: under key flooding, unrecognised callers degrade each other, which is a throttle rather than an out-of-memory. `RateLimitKeyDerivationTest` covers the key derivation directly.
- **Registry queries ignored the `countryCode` path variable.** `VerificationController` read `{countryCode}` on `registry/anomalies` and `registry/awaiting` and then called `findAnomalies()` and `findAwaitingConfirmation()`, which took no argument and returned every jurisdiction's rows. A Swedish supervisor querying the Swedish path received German and French registry entries. Registry contents are supervisory material subject to DORA Article 55 professional secrecy, so this was a disclosure across NCA boundaries, not a cosmetic defect. Both interface methods now take the country code, in both `InMemoryApprovalRegistry` and `AppendOnlyFileApprovalRegistry`; no unfiltered overload was left in place, because an unfiltered overload is how the mistake happens again. A `null` country matches nothing rather than everything, and entries whose own `countryCode` is null belong to no jurisdiction's answer. `ApprovalRegistryCountryScopeTest` runs the same scoping assertions against both implementations — including that an entry registered under `DE` is absent from every `SE` query — because two implementations answering one supervisory question differently would itself be a defect.
- **Nothing bounded the size of a request.** No field on `VerificationRequest`, `SignatureVerificationRequest` or `IssuanceConfirmation` carried a length constraint, `verify/batch` accepted a list of any length, and no configuration capped the request body. One request could therefore occupy a worker thread for as long as the caller wanted, and the per-principal rate limit does not help — it counts requests, not the work inside one. `@Size` now applies to every field, sized from the artefact it bounds with an order of magnitude of headroom (8 KiB for a PEM public key or CSR, 256 KiB for a vendor attestation blob, 16 KiB per certificate, 10 certificates per chain, 256 characters for a SHA-512 digest in hex); the reasoning is in each model's javadoc. `VerificationController.MAX_BATCH_SIZE` caps a batch at 200 and returns 413 before any verification runs — an Article 17(4) sweep of one jurisdiction is tens of entities, and a caller with more can page. Request bodies are capped at `gatekeeper.limits.max-http-request-size` (2 MB) by `RequestSizeLimitFilter`. That is a filter rather than a property because Spring Boot has none that fits: `server.max-http-request-header-size` bounds headers, `spring.servlet.multipart.max-request-size` bounds multipart, and `server.tomcat.max-http-form-post-size` bounds form encoding, while every request this gatekeeper accepts is JSON. The filter rejects a declared `Content-Length` above the cap with a clean 413; for chunked requests, where the size is not known until it has been read, it counts and aborts the stream, and the status in that case is whatever the container makes of a mid-parse `IOException` rather than a clean 413. The guarantee there is the memory bound, not the status code. `VerificationControllerBatchLimitTest` asserts that an oversized batch is refused without any verification being attempted, and that a batch exactly at the ceiling is accepted.

Not closed by any of the above: the reference build still defaults to `EphemeralReceiptSigner`, an in-memory registry, and mTLS off, and the limitations below still stand as written.

## Known limitations and their scope

### `EphemeralReceiptSigner` is not a real signature (Critical for production)

- **Risk.** A receipt signed by an ephemeral self-signed RSA-3072 key has no legal weight. An NCA cannot use it as non-repudiable evidence in a regulatory proceeding.
- **Mitigation in reference.** `EphemeralReceiptSigner` emits WARN logs at class load, on every key generation, and on every signature. The certificate it exposes carries `CN=REFERENCE-EPHEMERAL`. Accidental production use is structurally conspicuous.
- **Close in production.** Switch to `gatekeeper.signing.mode=configured` and point `gatekeeper.signing.keystore-path` at a PKCS#12 containing the NCA's organisation certificate — the certificate the NCA uses for ordinary administrative signing of supervisory acts.

### `ApprovalRegistry` is in-memory (High for production)

- **Risk.** Process restart loses all in-memory `ApprovalRegistry` records. The hash-chained `AppendOnlyFileAuditLog` is the durable side of the picture; the in-memory `ApprovalRegistry` exists for fast read-side state during the lifetime of a verification session.
- **Mitigation in reference.** A verify event and a confirm event, with principal, outcome bit and request and receipt digests, are written to `AppendOnlyFileAuditLog` synchronously on every state change, and the hash chain plus per-entry signature provide tamper-evidence for those entries even if the in-memory map is mutated. Public-key fingerprints, the registry status and the stored certificate are not in the audit log; they are persisted only by `AppendOnlyFileApprovalRegistry`, whose journal is not tamper-evident (`THREAT_MODEL.md`, Tampering). After a restart, supervisory queries served from `/v1/audit/...` reflect the durable state.
- **Close in production.** Replace `ApprovalRegistry` with a PostgreSQL-backed registry that derives state from the audit log on startup; the hash-chained log remains the canonical record.

### Marvell attestation format is unconfirmed (High)

- **Risk.** `MarvellAttestation` follows Marvell's published attestation page and the vendors' tools, but whether Azure's and Google's blobs use exactly that layout is unconfirmed.
- **Mitigation in reference.** Strict parsing inside the signed data; every attribute must be present; `MARVELL_FORMAT_UNCONFIRMED` keeps Azure and Google from ever reaching COMPLIANT.
- **Close in production.** Commit a real Azure and Google attestation as fixtures, confirm layout and modulus, and set `FORMAT_CONFIRMED_BY_REAL_SAMPLE`. Shared with the sibling repo.

### Pinned trust anchors confirmed against the manufacturers (closed 2026-10-31)

- **Risk.** The pinned constants come from the sources their comment blocks name (vendor repositories, the PKI Consortium, Microsoft's validator, Google's sample, vendor documentation). Since 1.7.0 the blocks also name each manufacturer's published file, and every anchor is confirmed against the manufacturer's own material: Yubico's and Securosys's by the real attestations from the reference hardware, which validate under them; Google's and Fortanix's by being byte-identical to the root in the manufacturer's published sample; Entrust's by Entrust's example warrants, which verify under KWARN-1; Thales's by its published `safenet-root.pem`, another certificate for the same key (serial 804500000007, also the root of Thales's PKC test vector); the first Marvell root by Marvell's `liquid_security_certificate.zip`, which holds another certificate (serial C0EAADF434DEDC17, expired 2025-11-16) for the same key; the Marvell LS2 root by Marvell's LiquidSecurity 2 certificate page (`liquidsecurity2-certificate-ls2-g-axxx-mi-f-bo.html`), which shows another certificate (2022-01-07 to 2032-01-05) with the same RSA modulus; Crypto4A's by being byte-identical to C4A_RCA on Crypto4A's support site (`https://support.crypto4a.com/cs/Certificate`) and in the file Crypto4A contributed to the PKI Consortium's repository (pull request #21).
- **Mitigation in reference.** `TrustAnchorPinningTest` locks the constants and their SHA-256 values, which are published in `README.md` for comparison; `gatekeeper.trust-anchors.<key>` lets the operator replace an anchor with its own copy, and logs a WARN when that copy differs from the constant. An override is checked for type, curve and self-signature, not for validity, BasicConstraints, key usage or key size.
- **Close in production.** Download each root from the manufacturer, compare it with the README values, and either confirm the constant or configure the copy (`DEPLOYMENT.md` §2.7). Shared with the sibling repo.

### Unauthenticated endpoints (High for production)

- **Risk.** The reference default is `gatekeeper.security.mtls.enabled=false`. Anybody with network reach can call `/v1/attestation/{countryCode}/verify`.
- **Mitigation in reference.** Startup emits a WARN log stating mTLS is disabled and the instance "MUST NOT be deployed to production". `SecurityConfig` hot-swaps between a permissive filter chain and a mTLS-enforced filter chain based on the property.
- **Close in production.** Set `gatekeeper.security.mtls.enabled=true`, configure `server.ssl.trust-store` + `server.ssl.client-auth=need`, optionally differentiate supervisory roles per `principal-attribute` (there is no cross-country authorisation hook in the code; see `THREAT_MODEL.md`).
- **Public by design.** `/v1/attestation/health`, `/v1/attestation/supported-vendors` and the `/v1/gatekeeper/keys`, `/anchor` and `/anchor/timestamps` evidence endpoints need no role even with mTLS on. Since 1.7.0 `supported-vendors` reports each verifier's active trust anchors (fingerprints, subjects, `origin`, `matchesPinned`), but not an override file's path on the server (`TrustAnchorOverrideWiringTest` asserts its absence).

### Request size and batch length (Low — was Medium, now bounded)

- **Risk.** `POST /v1/attestation/{countryCode}/verify/batch` accepted an arbitrarily large list and no field carried a length constraint, so a single request could occupy a worker thread indefinitely.
- **Mitigation in reference.** Three layers, all shipped: `@Size` on every request field, `VerificationController.MAX_BATCH_SIZE` (200) rejecting an oversized batch with 413 before any verification runs, and `RequestSizeLimitFilter` capping the body at `gatekeeper.limits.max-http-request-size` (2 MB). `RateLimitInterceptor` continues to bound the per-client request rate on top of that (10 batches/minute vs 600 verifies/minute in the `nca` profile).
- **Residual.** For a chunked request with no `Content-Length`, the body cap is enforced by counting bytes as they are read, so the caller sees a mid-parse failure rather than a clean 413. The memory bound holds; the status code is the container's.
- **Close in production.** Size the caps against the deployment's own traffic, and put an upstream API gateway in front for defence in depth.

### Step-7 confirmation replay (Medium)

- **Risk.** An attacker who knows a `verificationId` can flood the gatekeeper with confirmations.
- **Mitigation in reference.** `VerificationService.confirmIssuance()` requires the submitted issuance certificate to (a) chain to an issuer CA in `IssuerCaValidator`'s trust bundle, and (b) have a public key matching the attested key's fingerprint. Since 1.4.0 the confirmation is also bound to a server-issued single-use nonce, consumed atomically, and — with mTLS enabled — to the principal that performed the verification. A replayed confirmation fails the nonce check and, since 1.5.0, is written to the hash-chained audit log as a `CONFIRM` entry with `compliant=false` (an audit entry has no status field; the `ANOMALY_NONCE_MISMATCH` status is in the signed 400 response).
- **Residual.** With mTLS disabled there is no principal binding; the nonce still prevents reuse.

### HSM-held log key and RFC 3161 time-stamping tested only with test doubles (Medium — Article 2 §6.3 and §8.5 scope)

- **Risk.** Article 2 §6.3 and §8.5 protect the evidence chain with a log-signing key in an HSM, which cannot be exported, and with external RFC 3161 timestamps of the entries or of the chain head, which protect it against the key holder; with these, forward security by key evolution (Ma and Tsudik 2009) is not needed, because the key cannot be exported and a rewrite of entries an external timestamp already covers is detected. Since 1.7.0 the code supports both (`ConfiguredReceiptSigner` with a JCA keystore type and provider, `SigningKeyAttestation`, `AuditTimestamping`), but neither has run against a real HSM or a real TSA, and both are off in every shipped profile.
- **Mitigation in reference.** Without them the chain is still sound against anyone without the seal key: any tampering with a historical entry breaks `verifyChainIntegrity()` at that entry and at every entry that follows, and the published chain anchor (`/v1/gatekeeper/anchor`) fixes the head for anyone who retained it. The HSM path is exercised end to end with a test-only provider whose key is not extractable (`ConfiguredReceiptSignerHsmTest`), and the time-stamping path with a BouncyCastle TSA over loopback HTTP (`TimestampingConfigAndHttpTest`).
- **Residual.** An entry token or anchor record is outside the entry hash, so removing one is not detected by the chain check; anchors protect against the key holder only once a third party has retrieved them; an entry token is compared with the entry's own time only since 1.8.0 (`entry-token-tolerance-seconds`, `EntryTokenTimeTest`) — in 1.7.0 a chain written again and time-stamped anew passed the check — and a rewrite within that tolerance of the original writing is not distinguishable by time; TSA certificate revocation is not checked; the attestation is checked once, at start-up, for the active key.
- **Close in production.** Configure the seal in the HSM (`DEPLOYMENT.md` §2.5) and verify the start-up attestation, configure a (qualified) TSA in `entry` or `anchor` mode (`DEPLOYMENT.md` §2.6), and have a party outside the NCA retrieve the anchor records. The case-study Primus HSM has RFC 3161 licensed (HARDWARE_BASELINE.md §3.1).

---

## Regulatory mapping

| Regulatory source | Code reference |
| ----------------- | -------------- |
| DORA Regulation (EU) 2022/2554 Article 6(10) (verification of compliance) | `VerificationService.verify()` + vendor verifiers' `verifyCertChain()` — core claim of Article 1 |
| DORA Regulation (EU) 2022/2554 Article 17 (incident reporting windows) | Receipt + `ApprovalRegistry` entries carry the timestamps (`verificationTimestamp`, and `confirmationTimestamp` once Step 7 has run) needed to populate DORA Article 17 timelines; the hash-chained audit log preserves the full event stream |
| DORA Regulation (EU) 2022/2554 Article 19 (substantial incident reports) | Article 2 §8.6 uses the signed receipt stream as the evidence substrate; the audit-export endpoint `/v1/audit/export` is the dump format an investigator hands to the supervisor |
| DORA Regulation (EU) 2022/2554 Article 28 (contractual arrangements) | Verification occurs at certificate issuance, not per-transaction — matches Article 1's claim that the financial entity retains full verification responsibility irrespective of outsourcing |
| DORA Regulation (EU) 2022/2554 Article 28(6) (5-year retention with discoverable verifiability) | `AppendOnlyFileAuditLog` provides hash-chained append-only retention and never prunes; `gatekeeper.audit.retention-years` is set to 5 in `application.yaml` but no code reads it, so retention is an operational procedure (`SUPERVISORY_OPERATIONS.md` §5.3); `GET /v1/gatekeeper/keys` and `GET /v1/gatekeeper/anchor` make retroactive verifiability operational |
| DORA Regulation (EU) 2022/2554 Article 29 (concentration risk; "fully monitor outsourced functions") | Supervisory batch endpoint at `/v1/attestation/{countryCode}/verify/batch` aggregates compliance statistics across a population for Article 29 oversight; rate-limiting gap |
| DORA Regulation (EU) 2022/2554 Article 30(2)(c) (data protection provisions) | Article 2 §4.2: contractual HSM requirement without verification does not satisfy Article 30(2)(c); this gatekeeper is the verification mechanism that closes the gap |
| DORA Regulation (EU) 2022/2554 Article 32 (Oversight Forum) | The audit log + anchor publication is the evidence substrate the Oversight Forum consumes when assessing concentration risk and exploring mitigants |
| DORA Regulation (EU) 2022/2554 Article 35 (Lead Overseer powers) | Audit-query endpoints (`/v1/audit/witness`, `/v1/audit/range`, `/v1/audit/entity`, `/v1/audit/export`) are the operational substrate for the supervisory inspection power |
| EBA Regulation (EU) No 1093/2010 Article 17(4)/(6) (breach-of-Union-law procedure) | `VerificationController` exposes `/v1/attestation/{countryCode}/verify` path-variable-scoped per Member State; NCA operates the instance, EBA invokes Article 17 via the API |
| EBA Regulation (EU) No 1093/2010 Article 29 (supervisory convergence) | Wire-format compatibility (locked by `WireFormatGoldenBytesTest`) means cross-Member-State convergence consumes the same byte format from any operating NCA gatekeeper |
| EBA Regulation (EU) No 1093/2010 Article 35(1) (supervisory cooperation; access to records) | The audit-query endpoints are the legal-cooperation substrate; the signed export bundle is what a supervisor obtains for a formal inspection |
| Regulation (EU) 2024/1620 (AMLA) | AML supervisory competence transferred from EBA to AMLA; no AMLA-specific code is present in the reference. Article 1's AML observation (HSM verification is a prerequisite for AML risk assessment under Directive (EU) 2015/849) is an underlying structural point that survives the transfer |
| NIS2 Directive (EU) 2022/2555 Article 21(2)(g)/(h) (cryptographic policies; embed security in acquisition / maintenance) | Verification is the evidence-producing mechanism for the policy per Article 2 §4.4 |
| NIS2 Directive (EU) 2022/2555 Article 23 (incident reporting) | Same evidence substrate as DORA Article 19 |
| Cyber Resilience Act (Regulation (EU) 2024/2847) Annex I (secure-by-design + secure-by-default) | Verification enables continuous demonstration over product support life per Article 2 §4.4; CRA-specific product-lifecycle plumbing is not implemented |
| ISO/IEC 27001:2022 A.5.24–A.5.28 (incident management) | Article 2 §6.5 maps the signed-receipt stream into the ISMS incident playbook |
| ISO/IEC 27001:2022 A.8.15 (logging) | Hash-chained, per-entry-signed audit log with a per-key chain (1.7.0); chain integrity verifiable via `verifyChainIntegrity()` |
| ISO/IEC 27001:2022 A.8.17 (clock synchronization) | HARDWARE_BASELINE.md §3.1 time-sync infrastructure (PTP/NTP from GPS PPS) underpins this; the gatekeeper's entry timestamps are the host clock, and RFC 3161 tokens (1.7.0, optional) add a TSA's `genTime` |
| ISO/IEC 27001:2022 A.8.24 (use of cryptography) | Verification is the evidence-producing mechanism for A.8.24 |

---

## How to extend

Obvious extension points:

1. **Real `ReceiptSigner` backed by the NCA's production signing key.** Since 1.7.0 `ConfiguredReceiptSigner` takes a JCA keystore type and provider (`gatekeeper.signing.keystore-type`, `provider-class`, `provider-config`), so a PKCS#11 or vendor JCE provider against the NCA's HSM is configuration, not code; what remains is running it against a real HSM, which no test does. The production baseline is the organisation certificate the NCA uses for ordinary administrative signing of supervisory acts, hosted in an HSM.
2. **Persistent tamper-evident `ApprovalRegistry`.** Back with PostgreSQL; write a sibling `HashChainedApprovalRegistry` that appends each row with a SHA-256 of `(previous_hash || canonical_row_bytes)`; periodically seal the chain head with the `ReceiptSigner` for forward-secure anchoring.
3. **NCA-role authorisation.** `SecurityConfig` maps client-certificate principals to roles from configuration (`gatekeeper.security.roles`). An NCA that keeps its roles in a database replaces that mapping with a lookup against it.
4. **Rate limiting.** A Bucket4j filter is in place with an in-memory default configuration; a deployment with several instances needs a shared bucket store. That is not all such a deployment needs (this item named nothing else until 1.7.0): the audit log and the registry journal are serialised by locks inside one process, each instance keeps its own in-memory copy of both, and triangulation inquiries are held in memory. Each instance takes the next sequence number and the previous hash from its own copy, so two instances appending to one audit file write entries that do not link. Several instances need a shared store for the audit chain and the registry (item 2) before anything else.
5. **Step-7 nonce binding.** Implemented: `VerificationService.verify()` returns a 256-bit `confirmationNonce` (SecureRandom, base64url) bound to the `verificationId` in the registry; `confirmIssuance()` requires the FE to echo it back and rejects mismatches with HTTP 400. Extend with a TTL on the bound nonce if deployments need expiry beyond confirm-or-rejected.
6. **RFC 3161 timestamping.** Implemented in 1.7.0 for the audit log (`AuditTimestamping`, `entry` or `anchor` mode), tested only against a local TSA. Extensions: time-stamping receipts and verdicts themselves, checking TSA certificate revocation, back-filling tokens asynchronously instead of under the append lock. The Primus HSM operated for the case study has RFC 3161 licensed and activated (HARDWARE_BASELINE.md §3.1).
7. **Organisational gatekeeper profile.** Implemented in 1.7.0 as `application-org.yaml` (profile `org`). Its role patterns are templates; an organisation replaces them with its own and decides who consumes the event stream (its incident-response desk, internal audit).
8. **Additional vendor verifier.** Same extension pattern as the sibling repo — implement `HsmAttestationVerifier`, pin the root, anchor `CertPathValidator` at it, add the vendor to `HsmVendor` enum. `TestPki`-based rejection test stays the template. Since 1.7.0 a replaceable anchor also needs a key in `TrustAnchors`, an `@Autowired` constructor taking `TrustAnchors`, a "Pinned trust anchor" comment block and an entry in `TrustAnchorPinningTest`.
