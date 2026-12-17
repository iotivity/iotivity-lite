# Security Policy

## Supported Versions

Security fixes are made on the `master` branch and released in the next 2.2.5.x release.

| Version                                 | Supported |
|-----------------------------------------|-----------|
| `master` and the latest 2.2.5.x release | Yes       |
| Older releases                          | No        |

Backporting security fixes to older releases is not guaranteed. Users should upgrade to the latest release to receive security updates.

This policy will be updated if the project's supported release lines change.

## Reporting a Vulnerability

The IoTivity-Lite maintainers take security vulnerabilities seriously.

**Please do not report security vulnerabilities through public GitHub issues.**

If you discover a potential security vulnerability in IoTivity-Lite, please report it privately using one of the following methods:

- **GitHub Security Advisories:** https://github.com/iotivity/iotivity-lite/security/advisories/new
- **Email:** security@plgd.dev

Please include as much information as possible to help us understand and reproduce the issue.

A report should ideally contain:

- A description of the vulnerability.
- Affected IoTivity-Lite versions, components and build options (for example `OC_SECURITY`, `OC_PKI`, `OC_CLOUD`, `OC_TCP`, `OC_OSCORE`).
- The platform port (for example Linux, Windows, ESP32, Zephyr).
- Potential security impact.
- Steps to reproduce the issue.
- A proof of concept or minimal reproducer, if available.
- Any suggested mitigation or fix.

Please allow the maintainers reasonable time to investigate and address the issue before making it public.

## Scope

The following types of security issues are particularly relevant to IoTivity-Lite:

- Remote code execution and memory corruption (buffer overflows, out-of-bounds access, use-after-free, double free) triggered by network input.
- Denial of service caused by malformed or malicious CoAP messages or payloads.
- Memory exhaustion or uncontrolled resource allocation.
- Integer overflows and unsafe length handling in CoAP, CBOR and JSON parsing.
- Bypasses of the access control (ACL) checks or of the device state machine of the secure virtual resources (`doxm`, `pstat`, `cred`, `acl2`, `csr`, `roles`, `sp`, `sdi`).
- Ownership transfer or onboarding flaws that allow taking over a device.
- Certificate, role or cloud identity validation bypasses.
- DTLS, TLS and OSCORE configuration or implementation issues, including the project's mbedTLS patches.
- Disclosure of credentials, private keys or other data to unauthorized peers.
- Vulnerabilities in message parsing, option handling, Block-wise transfers, Observe and discovery.

Reports should demonstrate a realistic security impact and an applicable attack scenario.

The sample applications in `apps/` (which use test credentials), the test code, protocol interoperability issues and specification compliance problems without security impact are generally outside the security vulnerability scope.

## Response and Disclosure Process

The IoTivity-Lite maintainers aim to handle security reports promptly and transparently.

We follow these response targets:

- **Acknowledgement:** We aim to acknowledge receipt of a vulnerability report within 5 business days.
- **Initial assessment:** We aim to provide an initial assessment within 10 business days.
- **Status updates:** We aim to keep the reporter informed about investigation progress and remediation plans.
- **Target disclosure timeline:** We aim to resolve and disclose reported vulnerabilities within 90 calendar days of the initial report.

These are target timelines rather than guaranteed deadlines. Complex vulnerabilities may require additional investigation or coordination.

## Coordinated Disclosure and Disclosure Deadlines

We request that reporters keep vulnerability details confidential while a fix or mitigation is being developed.

The reporter and maintainers should coordinate a reasonable disclosure date, taking into account the vulnerability severity, affected users and availability of a fix.

The default disclosure target is 90 calendar days from the initial report.

If the maintainers do not acknowledge the report, fail to provide meaningful updates, or are unable to develop a fix or mitigation within a reasonable timeframe, the reporter may proceed with coordinated public disclosure after the 90-day period.

If additional time is necessary, the maintainers should communicate the reason and propose a revised disclosure date. Any extension should be agreed upon with the reporter.

For actively exploited vulnerabilities or situations presenting an immediate risk to users, an earlier disclosure timeline may be appropriate.

If the maintainers become unresponsive, the reporter is encouraged to make reasonable attempts to contact them through the alternative reporting channel listed above before proceeding with public disclosure.

The maintainers will make reasonable efforts to coordinate disclosure, publish a security advisory and provide a patched release when appropriate.

Reporters will be credited in security advisories when requested and appropriate.

## Security Advisories

Published security advisories and vulnerability information are available at:

https://github.com/iotivity/iotivity-lite/security/advisories

## Dependencies

Security issues affecting third-party dependencies (mbedTLS, TinyCBOR) should generally be reported to the respective upstream maintainers.

However, if a vulnerability in a dependency creates a demonstrable security issue in IoTivity-Lite through its integration, usage or the project's patches, please report it to the IoTivity-Lite maintainers as described above.
