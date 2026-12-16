# FreeSense OpenVPN Client Export template payload

- Imported: 2026-07-14
- Source archive: `https://files.netgate.com/packages/openvpn-client-export/openvpn-client-export-2.6.17.tgz`
- Archive size: `19169296` bytes
- Archive SHA-256: `013878fa5a6ad66e457e62b78f93411acc89a71d2dcad81304e3dac416494a15`

The two OpenVPN Windows installers were updated after that import:

- Updated: 2026-12-16, to 2.7.10-I001 (amd64 and x86)
- Source: `https://build.openvpn.net/downloads/releases/`
- Checked: valid Authenticode signatures from OpenVPN Inc.
- Removed the same day: the unsupported 2.4.12 installers for older Windows versions

The archive was verified against the matching public FreeBSD port `distinfo`
before extraction. The files under `client-export/template` are committed as
package source so FreeSense builds do not depend on a mutable external
distfile host or an R2 cache entry.

The OpenVPN installers retain their upstream licensing and embedded notices.
The FreeSense package integration remains licensed under Apache-2.0.
