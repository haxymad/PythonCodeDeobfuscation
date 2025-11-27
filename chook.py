#!/usr/bin/env python3
import builtins
import importlib.util
import sys
import io
import dis
import marshal
import contextlib
from pathlib import Path
import types

# ========= CONFIG =========
TARGET_PATH = Path("dumped_layer.py")   # adjust if your filename is different
OUT_DIR = Path("decoded_stages")
OUT_DIR.mkdir(exist_ok=True)

# If True: ONLY capture, do NOT actually run the payload.
# If False: capture + let it continue running (recommended once inside a VM/sandbox).
DECODE_ONLY = False

# ========= ORIGINAL FUNCS =========
orig_eval = builtins.eval
orig_exec = builtins.exec

_stage_counter = 0


def _next_id(prefix: str) -> str:
    global _stage_counter
    _stage_counter += 1
    return f"{prefix}_stage{_stage_counter:02d}"


def _save_text(src: str, label: str) -> Path:
    name = _next_id(label)
    path = OUT_DIR / f"{name}.py"
    path.write_text(src, encoding="utf-8")
    print(f"[+] Saved TEXT payload -> {path}")
    return path


def _save_codeobj(co: types.CodeType, label: str) -> None:
    name = _next_id(label)

    # 1) Marshal dump the raw code object
    bin_path = OUT_DIR / f"{name}.marshal"
    bin_path.write_bytes(marshal.dumps(co))
    print(f"[+] Saved CODEOBJ (marshal) -> {bin_path}")

    # 2) Disassembly for quick inspection
    txt_path = OUT_DIR / f"{name}_dis.txt"
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        dis.dis(co)
    txt_path.write_text(buf.getvalue(), encoding="utf-8")
    print(f"[+] Saved disassembly -> {txt_path}")


def _save_other(obj, label: str) -> None:
    name = _next_id(label)
    path = OUT_DIR / f"{name}_repr.txt"
    path.write_text(repr(obj), encoding="utf-8")
    print(f"[+] Saved UNKNOWN payload type -> {path}")


def _capture_payload(source, label: str):
    """Record whatever exec/eval is trying to run."""
    if isinstance(source, str):
        _save_text(source, label)
    elif isinstance(source, types.CodeType):
        _save_codeobj(source, label)
    else:
        _save_other(source, label)


def hooked_eval(source, globals=None, locals=None):
    print(f"[*] Intercepted eval(): type={type(source).__name__}")
    _capture_payload(source, "eval")

    if DECODE_ONLY:
        # Do NOT execute, just decode
        return None
    # Pass-through: still run it so later layers execute
    return orig_eval(source, globals, locals)


def hooked_exec(source, globals=None, locals=None):
    print(f"[*] Intercepted exec(): type={type(source).__name__}")
    _capture_payload(source, "exec")

    if DECODE_ONLY:
        # Do NOT execute, just decode
        return None
    # Pass-through
    return orig_exec(source, globals, locals)


def main():
    if not TARGET_PATH.exists():
        print(f"[-] Target file not found: {TARGET_PATH}")
        sys.exit(1)

    print(f"[+] Hooking builtins.eval and builtins.exec (DECODE_ONLY={DECODE_ONLY})")
    builtins.eval = hooked_eval
    builtins.exec = hooked_exec

    try:
        # Run dumped_layer.py as a module under our hooks
        spec = importlib.util.spec_from_file_location("dumped_layer", TARGET_PATH)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod

        print(f"[+] Importing {TARGET_PATH} under hooks...")
        spec.loader.exec_module(mod)
        print("[+] Import finished.")
    finally:
        # Always restore
        builtins.eval = orig_eval
        builtins.exec = orig_exec
        print("[+] Restored original builtins.")


if __name__ == "__main__":
    main()
