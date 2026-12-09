#!/usr/bin/env python3
"""Apply the observation-only display kick counters and the cancelled-swap release fix.

Byte-space replacement so it is independent of the checkout's line endings. Idempotent: a tree that
already holds the fixed file passes, and an unexpected file is refused.
"""
import argparse
import hashlib
import pathlib

ORIGINAL_SHA = "b2352649ff71449d5c3da259b04a097aad95f22b72127bd7240cf2a2b5f2a511"
FIXED_SHA = "9410f82500d863e123b8a54a717581de804d89d9311e1b03a424ed91cbfacf60"

REPLACEMENTS = [
    (b'extern "C" {volatile uint64_t native_legacy_swap_timeouts;}',
     b'extern "C" {volatile uint64_t native_legacy_swap_timeouts;}\n// Observation only: every kickSwapQueue entry, and why a kick stopped before copying anything.\nextern "C" {volatile uint64_t native_legacy_kicks,native_legacy_kick_early,native_legacy_kick_blocked,native_legacy_kick_nowork;}'),
    (b'    void kickSwapQueue() override {\n        armVsync();',
     b'    void kickSwapQueue() override {\n        native_legacy_kicks=native_legacy_kicks+1;\n        armVsync();'),
    (b'        if(enabled!=1 || transferred || !logicalPM || !bootMapping || !primary)return;',
     b'        if(transferred) {native_legacy_kick_early=native_legacy_kick_early+1;return;}\n        if(enabled!=1 || !logicalPM || !bootMapping || !primary) {native_legacy_kick_blocked=native_legacy_kick_blocked+1;return;}'),
    (b'        if(!request || !isValidated(request))return;',
     b'        if(!request || !isValidated(request)) {native_legacy_kick_nowork=native_legacy_kick_nowork+1;return;}'),
    (b'        native_legacy_swap_timeouts=native_legacy_swap_timeouts+1;\n        for(auto &entry: validated)entry=nullptr;\n        gpuRequest=nullptr;gpuRetired=false;transferred=false;\n        return true;',
     b"        native_legacy_swap_timeouts=native_legacy_swap_timeouts+1;\n        for(auto &entry: validated)entry=nullptr;\n        gpuRequest=nullptr;gpuRetired=false;transferred=false;\n        // Forget the frame references too. A stale held or latch request names a swap the family\n        // just cancelled, so the next frame's retire activateOnlyPendingSwap() fails, transfer\n        // never clears, and every later kick stops in the transferred gate above.\n        held=nullptr;heldSince=0;latchRequest=nullptr;\n        return true;"),
]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    args = parser.parse_args()
    root = pathlib.Path(args.root)
    candidates = [root / "drivers/GopFramebuffer/NativeLegacyDisplay.cpp"]
    candidates += sorted(root.rglob("drivers/GopFramebuffer/NativeLegacyDisplay.cpp"))
    seen, targets = set(), []
    for candidate in candidates:
        if candidate in seen or not candidate.is_file():
            continue
        seen.add(candidate)
        targets.append(candidate)
    if not targets:
        raise SystemExit("NativeLegacyDisplay.cpp not found")
    for target in targets:
        data = target.read_bytes()
        current = digest(data)
        if current == FIXED_SHA:
            print(f"already applied: {target}")
            continue
        if current != ORIGINAL_SHA:
            raise SystemExit(f"unexpected NativeLegacyDisplay.cpp sha256 {current} at {target}")
        fixed = data
        for old, new in REPLACEMENTS:
            if fixed.count(old) != 1:
                raise SystemExit(f"anchor not unique in {target}: {{old[:50]!r}}")
            fixed = fixed.replace(old, new, 1)
        result = digest(fixed)
        if result != FIXED_SHA:
            raise SystemExit(f"post-replacement sha256 {{result}} != {{FIXED_SHA}}")
        target.write_bytes(fixed)
        print(f"applied: {target} {ORIGINAL_SHA} -> {result}")


if __name__ == "__main__":
    main()
