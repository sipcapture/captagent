# Security Policy

## Supported Versions

Security fixes are applied to the latest release line only. Please make sure you
can reproduce an issue on the most recent release (or on `master`) before
reporting it.

| Version  | Supported          |
| -------- | ------------------ |
| 6.4.x    | :white_check_mark: |
| < 6.4    | :x:                |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues,
pull requests or the mailing list.**

Report them privately using one of these channels:

1. **GitHub Security Advisories (preferred):** open a private report at
   <https://github.com/sipcapture/captagent/security/advisories/new>.
2. **Email:** send the details to **support@sipcapture.org** with the subject
   prefix `[SECURITY] captagent`.

Please include as much of the following as you can:

- Captagent version (`captagent -v`) or commit hash, and how it was installed
  (release package, source build, distribution)
- Operating system and architecture
- Affected module(s) and relevant configuration (e.g. `captagent.xml`,
  `socket_pcap.xml`, `protocol_sip.xml`, `transport_hep.xml`), with any
  secrets removed
- Type of issue (e.g. out-of-bounds read/write, use-after-free, NULL
  dereference, infinite loop, injection in JSON/HEP output)
- Step-by-step reproduction instructions and, ideally, a minimal `.pcap` file
  or proof-of-concept input that triggers the issue
- Sanitizer output (ASan/UBSan) or a backtrace, if available
- Your assessment of the impact and how an attacker could reach the code path

## What to Expect

- **Acknowledgement** of your report within **5 business days**.
- An **initial assessment** (confirmed / not reproducible / out of scope)
  within **14 days**.
- We will keep you informed while a fix is prepared and agree with you on a
  disclosure date. We aim to release fixes for confirmed issues within
  **90 days** of the report.
- Fixes are published as a new release, together with a GitHub Security
  Advisory (and a CVE where appropriate).
- Reporters are credited in the advisory and release notes unless they ask to
  remain anonymous.

## Scope

Captagent captures and parses traffic from the network, so we are particularly
interested in:

- Memory-safety bugs in protocol parsers (SIP, SDP, RTP/RTCP, RTCP-XR, HEP,
  Diameter, ISUP/M2UA/M3UA, TLS, IP/TCP/UDP reassembly) reachable from captured
  or received packets
- Crashes or resource exhaustion (CPU, memory, file descriptors) triggered by
  crafted traffic
- Malformed or injected content in generated output (HEP, JSON, logs)
- Weaknesses in transport security (e.g. TLS handling towards the HEP
  collector)
- Privilege issues in the packaged service files, init scripts or default
  configuration

Generally **out of scope**:

- Issues that require an attacker to already control Captagent's configuration
  files or the local host with root privileges
- Vulnerabilities in third-party dependencies (libpcap, OpenSSL, libuv,
  json-c, etc.) that are not caused by how Captagent uses them; please report
  those upstream
- Denial of service through sheer traffic volume on the capture interface
- Unsupported versions listed above

## Fuzzing

Fuzzing harnesses and build scripts are available in the [`fuzzing/`](fuzzing/)
directory. Findings from fuzzing are welcome — please report them through the
private channels above together with the crashing input.

## Safe Harbor

We will not pursue legal action against researchers who make a good-faith
effort to follow this policy, avoid privacy violations and service disruption,
and give us reasonable time to address the issue before public disclosure.
