"""Read-only runtime update preview. Never installs files or restarts services.

The installed manifest must come from the locally trusted installation record.
It is a baseline for detecting drift, not permission to overwrite live files.
External copies (Guard, systemd, launchers) need a separate migration transaction.
"""
import json
from pathlib import Path
import stat
import tempfile

import release_bundle as bundle


def file_state(root, name):
    """Reject symlinks in every component, including dangling links."""
    path = root
    for part in Path(name).parts:
        path = path / part
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            return {"kind": "missing"}
        if stat.S_ISLNK(mode):
            return {"kind": "unsafe"}
        if path != root / name and not stat.S_ISDIR(mode):
            return {"kind": "unsafe"}
    if not stat.S_ISREG(mode):
        return {"kind": "unsafe"}
    if path.stat().st_size > bundle.MAX_FILE:
        return {"kind": "unsafe"}
    return {"kind": "file", "sha256": bundle.sha(path)}


def preview(installed_root, installed_manifest, archive, manifest, signature,
            trusted_key):
    root = Path(installed_root)
    if not root.is_absolute() or root.resolve() != root or not root.is_dir():
        raise ValueError("Installed root must be an absolute real directory")
    baseline_raw = Path(installed_manifest).read_bytes()
    baseline = bundle.metadata(baseline_raw)
    # Copy the small candidate metadata, so the preview describes exactly the
    # bytes verified by stage(), not a path replaced after verification.
    with tempfile.TemporaryDirectory(prefix="dkbox-update-preview-") as temp:
        metadata_path = Path(temp) / "manifest.json"
        with Path(manifest).open("rb") as source:
            raw = source.read(bundle.MAX_MANIFEST + 1)
        candidate = bundle.metadata(raw)
        metadata_path.write_bytes(raw)
        verified = bundle.stage(archive, metadata_path, signature, trusted_key,
                                Path(temp) / "verified",
                                minimum_sequence=baseline["sequence"])
        old = {row["path"]: row["sha256"] for row in baseline["files"]}
        new = {row["path"]: row["sha256"] for row in candidate["files"]}
        changes, conflicts = [], []
        unchanged = 0
        for name in sorted(old.keys() | new.keys()):
            current = file_state(root, name)
            reason = None
            if current["kind"] == "unsafe":
                reason = "unsafe_path"
            elif name in old and (current["kind"] != "file" or
                                      current.get("sha256") != old[name]):
                reason = "installed_file_changed_or_missing"
            elif name not in old and current["kind"] != "missing":
                reason = "unmanaged_file_collision"
            if reason:
                conflicts.append({"path": name, "reason": reason})
                continue
            if old.get(name) == new.get(name):
                unchanged += 1
                continue
            changes.append({"path": name,
                            "action": "add" if name not in old else
                                      "remove" if name not in new else "replace",
                            "before_sha256": old.get(name),
                            "after_sha256": new.get(name)})
    return {
        "schema": 1, "mode": "read_only_preview", "can_apply": False,
        "installed_version": baseline["version"],
        "candidate": verified, "unchanged_files": unchanged,
        "changes": changes, "conflicts": conflicts,
        "limitations": [
            "Local installation manifest must be trusted independently",
            "Unlisted files and private configuration are preserved, not audited",
            "Guard/systemd/launcher copies and service migrations are not covered",
            "Apply, independent recovery and external acceptance are not implemented",
            "Preview is not a lock; revalidate all inputs under lock before apply",
        ],
    }


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("installed-root", "installed-manifest", "archive", "manifest",
                 "signature", "trusted-key"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    result = preview(**vars(args))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 2 if result["conflicts"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
