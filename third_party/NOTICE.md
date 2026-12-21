# Third-party notices

DKBOX downloads optional services from their upstream repositories. Service
binaries, service source trees, private node configurations and personal data
are not included in this source-only installer package. The license of a
separate service is not replaced by the license of this installer.

The separately downloaded Linux amd64 cluster adapter uses Go and the modules
listed in `licenses/dkbox-cluster-linux-amd64.txt`, with their notices.

The license copies below preserve upstream wording and copyright notices.
`upstream-licenses.json` records their immutable Git blob IDs and SHA-256.
These are repository license snapshots; release-specific source and bundled
binary dependencies must also be retained/verified when redistributing binaries.

| Component | License | Upstream source |
| --- | --- | --- |
| XTLS/Xray-core | MPL-2.0 | https://github.com/XTLS/Xray-core |
| svenshi/oxidns | GPL-3.0 | https://github.com/svenshi/oxidns |
| YouROK/TorrServer | GPL-3.0 | https://github.com/YouROK/TorrServer |
| ViRb3/wgcf | MIT | https://github.com/ViRb3/wgcf |
| lampac-nextgen/lampac | AGPL-3.0 | https://github.com/lampac-nextgen/lampac |
| Mendex777/NextGateway_0.2 | GPL-3.0 | https://github.com/Mendex777/NextGateway_0.2 |
| stamparm/ipsum | Unlicense | https://github.com/stamparm/ipsum |
| C24Be/AS_Network_List | BSD-2-Clause | https://github.com/C24Be/AS_Network_List |
| MHSanaei/mtg-multi | MIT | https://github.com/MHSanaei/mtg-multi |
| runetfreedom/russia-v2ray-rules-dat | GPL-3.0 | https://github.com/runetfreedom/russia-v2ray-rules-dat |
| Loyalsoldier/v2ray-rules-dat | GPL-3.0 | https://github.com/Loyalsoldier/v2ray-rules-dat |

NextGateway is an engineering reference. This runtime package does not contain
its frontend/backend source tree. Its license is recorded to keep attribution
explicit; this is not a claim that independently written modules are NG code.

Lampac is an optional, separately downloaded AGPL-3.0 service. Its exact upstream
installer is verified before execution; the wrapper modifies temporary staging
paths and postpones service startup until local configuration is ready. This
wrapper is not a license grant for Lampac or its bundled modules. Do not strip
upstream license/source links from the installed service.

Xray release archives are verified against upstream checksum files. A checksum
obtained from the same upstream is integrity checking, not an independent
publisher signature. DKBOX release signatures must be treated separately.

TorrServer release/source attribution is in `torrserver/NOTICE.md`.
Standard rule lists and blocklists retain their upstream licenses. User-provided
rules, domains, credentials and access keys are not release assets.
