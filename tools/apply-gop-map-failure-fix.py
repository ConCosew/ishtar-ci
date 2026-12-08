#!/usr/bin/env python3
"""Apply the verified GOP map-failure patch to the exact pinned source used by the build.

Uses a byte-space hunk application so it is independent of the checkout's line endings.
"""
import argparse
import hashlib
import pathlib
import sys

PATCH_SHA = "e52f5a36e33e50901ad440bd5ab91c3b4708b276a3671e23cf6379b184a35706"
ORIGINAL_SHA = "c0ec215b80a5907feb07b9dfdce3ac703f202568e4854b59859a51b958474e53"
FIXED_SHA = "36e7d12e6de913fe571b525a86a0dd6332291f473940a310367c99563f413dc5"
OLD_LINE = b"        IOLockUnlock(gate);OSSafeReleaseNULL(map);__atomic_fetch_add(&native_gop_gpu_failures,1,__ATOMIC_RELAXED);return kIOReturnNoMemory;"
NEW_LINES = [
    b"        // A failed import must retire this offered hand-off before returning. Leaving",
    b"        // swap.offered/delivered set makes every later offer fail and leaves the",
    b"        // corresponding legacy swap waiting until its five-second cancellation.",
    b"        // The map was built without the gate held, so close/stop may have already",
    b"        // consumed this offer (or another sequence may now be active). Only retire",
    b"        // the exact sequence owned by this wait, never a newer swap.",
    b"        const bool ownsOffer=swap.offered && swap.sequence==sequence;",
    b"        if(ownsOffer) {",
    b"            auto failed=swap;",
    b"            swap={};",
    b"            IOLockUnlock(gate);",
    b"            OSSafeReleaseNULL(map);",
    b"            if(failed.memory)failed.memory->release();",
    b"            __atomic_fetch_add(&native_gop_gpu_failures,1,__ATOMIC_RELAXED);",
    b"            native_legacy_gpu_complete(failed.display,kIOReturnNoMemory);",
    b"        } else {",
    b"            IOLockUnlock(gate);",
    b"            OSSafeReleaseNULL(map);",
    b"        }",
    b"        return kIOReturnNoMemory;",
]


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_newlines(data: bytes, replacement: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n").replace(b"\n", replacement)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--patch", required=True)
    args = parser.parse_args()

    patch = pathlib.Path(args.patch)
    if digest(patch.read_bytes()) != PATCH_SHA:
        raise SystemExit(f"patch SHA mismatch: {digest(patch.read_bytes())} != {PATCH_SHA}")

    root = pathlib.Path(args.root)
    candidates = [root / "drivers/GopFramebuffer/NativeGOPPresenter.cpp"]
    candidates += sorted(root.rglob("drivers/GopFramebuffer/NativeGOPPresenter.cpp"))
    seen, sources = set(), []
    for path in candidates:
        resolved = path.resolve()
        if path.is_file() and resolved not in seen:
            seen.add(resolved)
            sources.append(path)
    if len(sources) != 1:
        raise SystemExit(f"expected exactly one NativeGOPPresenter.cpp under {root}, found {len(sources)}: {sources}")
    source = sources[0]
    raw = source.read_bytes()
    before = digest(raw)
    if before == FIXED_SHA:
        print(f"GOP presenter already patched: {source} sha256={before}")
        return 0
    if before != ORIGINAL_SHA:
        raise SystemExit(f"GOP presenter source SHA mismatch: {before} != {ORIGINAL_SHA}; refusing to patch")

    old = normalize_newlines(OLD_LINE, b"\r\n" if b"\r\n" in raw else b"\n")
    new = normalize_newlines(b"\n".join(NEW_LINES), b"\r\n" if b"\r\n" in raw else b"\n")
    if raw.count(old) != 1:
        raise SystemExit(f"expected exactly one target line, found {raw.count(old)}")
    patched = raw.replace(old, new)
    after = digest(patched)
    if after != FIXED_SHA:
        raise SystemExit(f"GOP presenter post-patch SHA mismatch: {after} != {FIXED_SHA}")
    source.write_bytes(patched)
    print(f"GOP presenter patched: {source} {before} -> {after}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
