# IoTivity-Lite Security Threat Model

## 1. Project overview

IoTivity-Lite is a small C implementation of the Open Connectivity
Foundation (OCF) specification for constrained IoT devices. It is used as
the device (server) side, as a client, and as an onboarding tool (OBT).
It runs on Linux, Windows, Android, ESP32, Zephyr and other platforms;
the Linux port (`port/linux`) is the reference.

Main parts:

- **Messaging** (`messaging/coap`): CoAP over UDP (RFC 7252) and TCP
  (RFC 8323), block-wise transfers, Observe, separate responses,
  signaling messages (CSM, Ping/Pong, Release, Abort) and OSCORE
  (RFC 8613).
- **Resource layer** (`api/`): the resource model and request routing
  (`oc_ri.c`, `oc_ri_server.c`), discovery (`/oic/res`, `/.well-known/core`),
  the device, platform and configuration resources, collections and the
  collection resource factory, introspection, maintenance (`/oic/mnt`),
  software update, push notifications, ETag support, and the
  representation encoders and decoders (`oc_rep*.c`: CBOR via TinyCBOR,
  and JSON).
- **Security** (`security/`): the secure virtual resources (SVRs)
  `/oic/sec/doxm`, `pstat`, `cred`, `acl2`, `csr`, `roles`, `sp`, `sdi`
  and `ael`; the device states RESET, RFOTM, RFPRO, RFNOP and SRESET;
  ownership transfer methods (Just Works, random PIN, manufacturer
  certificate); access control (`oc_acl.c`); certificate parsing,
  generation and validation (`oc_certs*.c`, `oc_pki.c`); role
  certificates; DTLS/TLS sessions on top of a patched mbedTLS
  (`oc_tls.c`, `patches/mbedtls/`); OSCORE contexts; and persistent
  storage of the SVRs (`oc_store.c`).
- **Onboarding tool library** (`security/oc_obt*.c`): onboarding and
  provisioning of other devices.
- **Cloud client** (`api/cloud`): the `/CoapCloudConfResURI` resource,
  sign-up, sign-in, token refresh, sign-out and resource publishing to
  an OCF cloud (for example plgd hub) over TLS, with identification of
  the cloud by the UUID in its certificate.
- **plgd extensions** (`api/plgd`): plgd time and the device
  provisioning service (DPS) client, which provisions credentials, ACLs
  and the cloud configuration from a remote service.
- **Platform ports** (`port/`): sockets, IP and TCP adapters, interface
  and address handling, storage, clocks and random numbers.

Dependencies are git submodules: mbedTLS (with project patches that add
the OCF anonymous ECDH and PSK cipher suites and the OCF configuration),
TinyCBOR and googletest.

## 2. Security objectives

- **Authentication and access control.** Once a device is owned, every
  request to a resource, including the SVRs, must pass the ACL check for
  the authenticated peer (its UUID, role or connection type). Unsecured
  endpoints must not reach resources that need a secure connection.
- **Device state machine.** SVRs must only change in the device states
  that allow it (RFOTM, RFPRO, SRESET), and only by the owner or the
  onboarding tool the specification allows. A device must not leave or
  re-enter ownership transfer without the intended trigger.
- **Ownership transfer.** Only the party that completed the selected
  ownership transfer method may become the owner; random PINs, PSKs and
  derived keys must not leak or be guessable beyond their design.
- **Credentials and certificates.** Credentials (PSKs, private keys,
  certificates, OSCORE keys) must never be readable by unauthorized
  peers. Certificate chains, key usages, validity periods and roles
  must be checked before they grant access. The cloud must be
  identified by the UUID in its certificate when a server id (`sid`)
  is configured.
- **Transport security.** DTLS, TLS and OSCORE must not accept
  messages that fail authentication or replay checks, and must not fall
  back to an unsecured path.
- **Memory safety and availability.** Remotely supplied messages,
  options, payloads and certificates must never cause out-of-bounds
  access, use-after-free, double free, integer overflow with memory
  impact, or a crash, hang or unbounded resource use on the device.
- **Integrity of persisted state.** Stored SVRs and cloud
  configuration must not be corruptible through remote requests into a
  state that weakens security after a restart.

## 3. Threat actors and attack surface

- **Unauthenticated network attacker** on the same link or network:
  sends unicast and multicast CoAP over UDP (ports 5683 and the
  dynamically assigned secure ports), opens TCP/TLS connections, and
  starts DTLS/TLS handshakes. This is the most important actor: a
  device in RFOTM is reachable by anyone on the network.
- **Authenticated but unprivileged peer**: a client with valid
  credentials but limited ACL entries that tries to read or change
  resources or SVRs it should not.
- **Malicious onboarding tool or cloud**: a rogue OBT during ownership
  transfer, or a server that pretends to be the configured cloud or
  DPS and sends crafted responses.
- **Malicious device** (when the stack acts as a client or OBT):
  crafted responses to discovery, GET/POST/observe requests and to
  onboarding steps.

Entry points:

- CoAP message parsing: header, token, options (including large and
  repeated options, extended lengths, Uri-Path/Query, Content-Format,
  Accept, Block1/Block2, Size1/Size2, Observe, OSCORE), and TCP length
  framing and signaling messages.
- Block-wise transfers and their buffers (`oc_blockwise.c`), separate
  responses and observe registrations.
- Payload decoding: CBOR (TinyCBOR and `oc_rep_decode.c`) and JSON
  (`oc_rep_decode_json.c`), nested objects and arrays, strings, byte
  strings, and the conversion into `oc_rep_t` trees.
- Query parsing (`oc_query.c`), resource and interface selection,
  discovery filtering and ETag handling.
- SVR handlers: payloads to `doxm`, `pstat`, `cred` (including PEM and
  DER certificate data), `acl2`, `csr`, `roles`, `sp`, `sdi`, `ael`.
- DTLS/TLS handshakes: PSK identity, certificate chains, the anonymous
  ECDH cipher suite used during ownership transfer, session
  management and inactivity handling (`oc_tls.c`).
- OSCORE: option parsing, context lookup, decryption, replay window
  and sequence number handling.
- Cloud client: the cloud configuration resource, responses to
  sign-up/sign-in/refresh, and the cloud certificate check.
- DPS client: every response from the provisioning service
  (credentials, ACLs, cloud configuration, time).
- Collections and the resource factory (`oc_collection.c`,
  `oc_resource_factory.c`): creating and deleting resources remotely.
- Software update, maintenance (factory reset, reboot) and push
  resources.
- Persistent storage loading at start-up (`oc_store.c`,
  `oc_cloud_store.c`) when the storage was written from remote input.

## 4. Vulnerability classes of interest

### Critical

- Remote code execution or memory corruption reachable by an
  unauthenticated network attacker (including via multicast or during
  RFOTM).
- Taking ownership of an owned device, or completing ownership
  transfer without the required credential or PIN.
- Bypassing the ACL check or the device state checks to change SVRs,
  credentials or ACLs.
- Accepting a forged peer identity: certificate chain, role, PSK or
  cloud identity checks that can be bypassed.

### High

- Memory corruption or out-of-bounds read that needs an authenticated
  but unprivileged peer, or a malicious cloud, DPS or device.
- Disclosure of credentials, private keys, PSKs or OSCORE keys.
- Remote crash, hang or memory exhaustion of a device by an
  unauthenticated attacker (a constrained device is often left
  unusable until a power cycle).
- OSCORE or DTLS/TLS replay, downgrade or fallback to unsecured
  communication.

### Medium

- Remote crash or resource exhaustion that needs an authenticated peer
  or a malicious server the device trusts.
- Information disclosure of non-credential data to an unauthorized
  peer.
- Persistent state corruption that survives restart without a direct
  security bypass.
- Undefined behaviour (signed overflow, misaligned access, null
  pointer arithmetic) reachable from remote input without a
  demonstrated memory impact.

### Low / Informational

- Issues that need local access or control of the application's own
  API calls with invalid arguments.
- Specification compliance issues without security impact.
- Defensive improvements without a demonstrated impact.

Memory safety bugs without a working exploit are rated by their
reachability (who can trigger them) as above; an out-of-bounds write is
not capped at a lower severity because no exploit is shown.

## 5. Testing guidance

The image in `.oss-scanner/Dockerfile` builds a Debug configuration with
AddressSanitizer and UndefinedBehaviorSanitizer in `/src/build`, with
security (PKI, OSCORE), cloud, TCP, IPv4, device provisioning, push,
maintenance, software update, collections, ETag and the JSON encoder
enabled. It builds the unit tests (`apitest`, `messagingtest`,
`securitytest`, `cloudtest`, `plgdtest`, `platformtest`, `utiltest`,
`timestamptest`) and the sample applications in `/src/build/apps`
(for example `server`, `client`, `simpleserver_pki`, `cloud_server`
and `dps_cloud_server`).

- Run the tests with `ctest --label-regex oc-unittest` in `/src/build`,
  or run a test binary directly with `--gtest_filter`.
- Tests that start a device (`*WithServer*`) need a non-loopback
  network interface, and the DTLS server tests also an IPv6 address on it.
  Without one (for example `docker run --network none`) they fail for
  that reason alone.
- Good starting points for harnesses: `coap_udp_parse_message` and the
  TCP parser in `messaging/coap/coap.c`, the option parsers in
  `messaging/coap/options.c`, `oc_parse_rep` in `api/oc_rep_decode.c`,
  the query parser, the SVR decode functions (`oc_sec_decode_*`), the
  certificate parsing and validation in `security/oc_certs*.c`, and the
  OSCORE parser in `messaging/coap/oscore.c`.
- Exercise the device states: send SVR updates in each state, as an
  unauthenticated peer and as an authenticated peer without ACL
  entries.
- Exercise block-wise transfers with inconsistent sizes, offsets and
  block numbers, and many concurrent transfers.
- Exercise observe registration and cancellation with many clients,
  and connection teardown during pending requests.

When possible, include a minimal reproducer: a raw CoAP message (hex),
a payload, or a gtest test case against the stack.

## 6. Scope and exclusions

In scope: the code in `api/`, `messaging/`, `security/`, `util/`,
`port/linux/`, `port/common/`, `port/*.h` and the mbedTLS patches in
`patches/mbedtls/`.

Out of scope, unless the issue also affects the in-scope code:

- The sample applications in `apps/` and the onboarding tool front-end
  in `onboarding_tool/` (they are examples, often with hard-coded test
  credentials), and the test code in `tests/` and `*/unittest/`.
- The test certificates and keys in `apps/pki_certs` and other test
  data.
- Bindings and wrappers: `swig/` (Java) and `python/`.
- Ports other than Linux, unless the same code path is shared.
- Vulnerabilities in mbedTLS, TinyCBOR or googletest themselves.
  Report them only when IoTivity-Lite uses them in a vulnerable way or
  when the project's mbedTLS patches introduce the issue.
- Weak behaviour that the OCF specification requires (for example the
  anonymous ECDH cipher suite during Just Works ownership transfer, or
  unsecured discovery of `/oic/res` and `/oic/sec/doxm`).
- Debug-only features (`OC_DEBUG`, test properties of the DPS client)
  that are not enabled in production builds, unless the issue is also
  present without them.
- Denial of service that needs an unrealistic packet rate from a
  network attacker, or that only exhausts the fixed pools the
  application configured with `OC_MAX_*` / `oc_set_max_app_data_size`
  and recovers once the attacker stops.

## 7. Reporting expectations

For every finding, please include:

- Title and affected source file and function.
- Severity and rationale, using section 4.
- Attacker capabilities and prerequisites (device state, network
  position, credentials, enabled build options).
- Concrete attack scenario.
- Reproducer where possible (raw message, payload or test case).
- Expected versus actual behaviour, with the sanitizer output if any.
- A suggested minimal patch and a regression test.

Prefer actionable findings over speculative concerns, and report one
finding per root cause.
