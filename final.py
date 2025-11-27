#!/usr/bin/env python3
"""
full_unpack.py

Two main modes:

1) UNPACK MODE  (default)
   Usage:
       python3 full_unpack.py input_packed.pyc output_stage2.pyc

   - Hooks builtins.eval
   - Runs input_packed.pyc
   - Captures decrypted Python stub into decoded_eval.py
   - Also writes each eval payload to captured_payloads/payload_XXX.py
   - Extracts inner blob from decoded_eval.py and writes output_stage2.pyc

2) DECODE MODE  (disassembly only, no exec)
   Usage:
       python3 full_unpack.py --decode some.pyc [--decode-out decodeInstruction.txt]

   - Reads some.pyc
   - Loads code object (no import/exec)
   - Writes disassembly into decodeInstruction.txt (or the path you specify)
"""

import argparse
import ast
import base64
import builtins
import contextlib
import importlib.util
import importlib._bootstrap_external as _be  # CPython internal helper
import io
import lzma
import marshal
import sys
import time
from pathlib import Path


# ========== STAGE 1: HOOK EVAL AND CAPTURE STUB + PAYLOADS ==========

def hook_and_run_pyc(pyc_path: Path, stub_path: Path, capture_dir: Path) -> None:
    """
    Replace builtins.eval with a hook that logs the decrypted source
    into stub_path and into numbered files in capture_dir, then exec() the given .pyc.
    """
    orig_eval = builtins.eval

    # Prepare capture dir
    if capture_dir.exists():
        for f in capture_dir.iterdir():
            if f.is_file():
                f.unlink()
    else:
        capture_dir.mkdir(parents=True, exist_ok=True)

    payload_idx = 0

    def hooked_eval(source, globals=None, locals=None):
        nonlocal payload_idx
        try:
            # Normalize to str for writing
            if isinstance(source, bytes):
                try:
                    src_str = source.decode("utf-8", errors="ignore")
                except Exception:
                    src_str = repr(source)
            else:
                src_str = str(source)

            payload_idx += 1

            print("========== INTERCEPTED eval() PAYLOAD PREVIEW ==========")
            print(src_str[:400])
            print("... [preview truncated] ...")
            print("========================================================")

            # Append to global stub (for Stage 2)
            mode = "a" if stub_path.exists() else "w"
            with stub_path.open(mode, encoding="utf-8", errors="ignore") as f:
                f.write("# ==== NEW EVAL PAYLOAD ====\n")
                f.write(src_str)
                f.write("\n\n")

            # Write each payload as its own file
            payload_file = capture_dir / f"payload_{payload_idx:03d}.py"
            payload_file.write_text(src_str, encoding="utf-8", errors="ignore")

            print(f"[+] Full eval payload #{payload_idx} dumped to: {payload_file}", file=sys.stderr)
            print(f"[+] Appended payload #{payload_idx} to stub: {stub_path}", file=sys.stderr)

        except Exception as e:
            print(f"[!] Error inside hooked_eval: {e}", file=sys.stderr)

        # Do NOT execute decrypted code – return harmless value.
        return None

    # Install hook
    builtins.eval = hooked_eval
    print(f"[*] Patched builtins.eval -> hooked_eval")
    print(f"[*] Running {pyc_path} to capture eval() payload(s)...")

    try:
        spec = importlib.util.spec_from_file_location("packed_mod", str(pyc_path))
        if spec is None or spec.loader is None:
            print(f"[!] Failed to create spec for {pyc_path}", file=sys.stderr)
            raise RuntimeError("spec_from_file_location failed")

        mod = importlib.util.module_from_spec(spec)
        sys.modules["packed_mod"] = mod

        try:
            spec.loader.exec_module(mod)
            print("[*] Module exec finished without exception.")
        except Exception as e:
            # Expected: once eval returns None, the packer usually crashes.
            print(f"[!] Module raised exception (expected with hooked eval): {e}", file=sys.stderr)

    finally:
        # Always restore eval
        builtins.eval = orig_eval
        print("[*] Restored builtins.eval")

    if not stub_path.exists() or stub_path.stat().st_size == 0:
        raise RuntimeError("[-] decoded_eval stub was not created – packer may not have called eval()")

    if payload_idx == 0:
        print("[!] Warning: no eval payloads were captured.", file=sys.stderr)
    else:
        print(f"[+] Total eval payloads captured: {payload_idx}")


# ========== STAGE 2: EXTRACT BLOB FROM decoded_eval.py AND BUILD .PYC ==========

def extract_code_object(stub_path: Path):
    """
    Parse decoded_eval.py, reconstruct the inner exec string,
    extract the big bytes literal, and decode it into a code object.
    Mirrors your previous extract/analyze logic.
    """
    text = stub_path.read_text(encoding="utf-8", errors="ignore")

    # decoded_eval.py is essentially:
    #   exec(''.join([...chars...]))
    mod = ast.parse(text, filename=str(stub_path), mode="exec")
    if not mod.body or not isinstance(mod.body[0], ast.Expr):
        raise RuntimeError("Unexpected decoded_eval.py structure (no Expr at top)")

    outer_call = mod.body[0].value
    if not (isinstance(outer_call, ast.Call) and outer_call.args):
        raise RuntimeError("Top-level is not exec(...) with args")

    # First arg to exec is ''.join([...])
    join_call = outer_call.args[0]
    if not (
        isinstance(join_call, ast.Call)
        and isinstance(join_call.func, ast.Attribute)
        and isinstance(join_call.func.value, ast.Constant)
        and join_call.func.value.value == ""
        and join_call.func.attr == "join"
    ):
        raise RuntimeError("Expected ''.join([...]) in exec()")

    char_list = join_call.args[0]
    if not isinstance(char_list, ast.List):
        raise RuntimeError("Unexpected character list type in join()")

    # Rebuild the inner source string that gets executed
    inner_src = "".join(
        e.value for e in char_list.elts
        if isinstance(e, ast.Constant) and isinstance(e.value, str)
    )

    print(f"[+] Reconstructed inner stub source, length = {len(inner_src)} chars")

    # Now parse that inner_src, which looks like:
    #   _ = lambda __: marshal.loads(lzma.decompress(base64.b64decode(__[::-1])))
    #   exec((_)(b'.....'))
    inner_mod = ast.parse(inner_src, filename="<inner>", mode="exec")

    blob = None
    for node in ast.walk(inner_mod):
        if isinstance(node, ast.Constant) and isinstance(node.value, (bytes, bytearray)):
            if blob is None or len(node.value) > len(blob):
                blob = node.value

    if blob is None:
        raise RuntimeError("Could not find payload bytes literal in inner stub")

    print(f"[+] Found BLOB of size {len(blob)} bytes")

    # This mirrors the stub logic: __[::-1] → base64 → lzma → marshal.loads
    b64_payload = blob[::-1]
    raw = base64.b64decode(b64_payload)
    decompressed = lzma.decompress(raw)
    code_obj = marshal.loads(decompressed)

    if not isinstance(code_obj, type((lambda: 0).__code__)):
        raise RuntimeError("Decoded payload is not a code object")

    print("[+] marshal.loads() -> code object")
    return code_obj


def write_pyc(code_obj, out_path: Path):
    """
    Turn a code object into a valid .pyc file for the current Python version,
    using CPython's own helper.
    """
    mtime = int(time.time())
    pyc_data = _be._code_to_timestamp_pyc(code_obj, mtime, 0)
    out_path.write_bytes(pyc_data)
    print(f"[+] Wrote .pyc to {out_path}")


# ========== DECODE/DISASSEMBLE MODE ==========

def decode_pyc_to_disasm(pyc_path: Path, out_txt: Path):
    """
    Read a .pyc, load the code object (no import/exec), and
    write disassembly to out_txt (decodeInstruction.txt).
    """
    data = pyc_path.read_bytes()
    if len(data) < 16:
        raise RuntimeError("PYC file too small to contain header + code")

    # For Python 3.7+ timestamp pyc: first 16 bytes are header.
    # The rest is marshal.dumps(code_obj).
    code_obj = marshal.loads(data[16:])

    import dis
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        dis.dis(code_obj)

    out_txt.write_text(buf.getvalue(), encoding="utf-8", errors="ignore")
    print(f"[+] Wrote disassembly to {out_txt}")


# ========== MAIN ==========

def main():
    parser = argparse.ArgumentParser(description="Unpack packed .pyc and/or disassemble .pyc")
    parser.add_argument("input", nargs="?", help="input .pyc file (packed or normal)")
    parser.add_argument("output", nargs="?", help="output .pyc file (stage2) in unpack mode")
    parser.add_argument("--stub", default="decoded_eval.py",
                        help="path for decoded eval stub (default: decoded_eval.py)")
    parser.add_argument("--capture-dir", default="captured_payloads",
                        help="directory to store individual eval payloads")
    parser.add_argument("--decode", action="store_true",
                        help="decode/disassemble the given .pyc instead of unpacking")
    parser.add_argument("--decode-out", default="decodeInstruction.txt",
                        help="output text file for disassembly in --decode mode")

    args = parser.parse_args()

    # DECODE MODE
    if args.decode:
        if not args.input:
            parser.error("When using --decode, you must supply an input .pyc (e.g. x.pyc)")
        pyc_path = Path(args.input)
        out_txt = Path(args.decode_out)
        if not pyc_path.is_file():
            parser.error(f"Input .pyc not found: {pyc_path}")
        print(f"[+] Decoding/disassembling {pyc_path} -> {out_txt}")
        decode_pyc_to_disasm(pyc_path, out_txt)
        return

    # UNPACK MODE
    if not args.input or not args.output:
        parser.error("Unpack mode requires input and output .pyc (e.g. full_unpack.py example.pyc x.pyc)")

    in_pyc = Path(args.input)
    out_pyc = Path(args.output)
    stub_path = Path(args.stub)
    capture_dir = Path(args.capture_dir)

    if not in_pyc.is_file():
        parser.error(f"Input .pyc not found: {in_pyc}")

    print(f"[+] Input packed .pyc : {in_pyc}")
    print(f"[+] Output stage2 .pyc: {out_pyc}")
    print(f"[+] Stub path          : {stub_path}")
    print(f"[+] Capture dir        : {capture_dir}")

    # Clean old stub if present
    if stub_path.exists():
        stub_path.unlink()

    # Stage 1: run packed .pyc with eval-hook to get decoded_eval.py + captured_payloads
    hook_and_run_pyc(in_pyc, stub_path, capture_dir)

    # Stage 2: from decoded_eval.py -> code object -> stage2 .pyc
    code_obj = extract_code_object(stub_path)
    print(f"[+] Top-level code object: {code_obj!r}")
    write_pyc(code_obj, out_pyc)

    print("[*] Done. You can now decompile or --decode", out_pyc)


if __name__ == "__main__":
    main()

