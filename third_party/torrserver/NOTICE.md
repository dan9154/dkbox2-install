# TorrServer

Optional standalone and embedded service: YouROK/TorrServer, GPL-3.0.
Release MatriX.150, source commit `0c48c9ac78de2864f5fc9341e8caf89d355a4850`:
https://github.com/YouROK/TorrServer/tree/0c48c9ac78de2864f5fc9341e8caf89d355a4850

The installer downloads the original upstream binary, verifies the pinned size
and SHA-256 in `config/service-source-lock.json`, and installs LICENSE beside it.
No TorrServer source or binary is modified or included in this repository.
The native Python controller was written for DKBOX; it uses the public HTTP API.

Source reviewed: `server/web/api/settings.go`, `server/web/auth/auth.go`,
`server/torr/apihelper.go`, `server/settings/btsets.go`.
Settings updates drop active torrents; credentials are loaded at process start.
