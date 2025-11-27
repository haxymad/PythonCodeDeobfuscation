#!/usr/bin/env python3
import marshal
from pathlib import Path

STAGES = Path("decoded_stages")
EXEC_STAGE1 = STAGES / "exec_stage01.marshal"
FINAL_STAGE = STAGES / "eval_stage23.marshal"

captured = {"src": None}

def fake_exec(source, globals=None, locals=None):
    print(f"[*] fake_exec CALLED (type={type(source).__name__})")
    captured["src"] = source
    return None

# Sandbox where all layers will be executed
sandbox = {
    "__builtins__": __builtins__,
    "exec": fake_exec,   # patch exec AFTER the earlier layers
}

print("[+] Loading and executing exec_stage01.marshal ...")

# ---- 1. RUN exec_stage01 first (bootstraps obfuscated variables) ----
co1 = marshal.loads(EXEC_STAGE1.read_bytes())

# IMPORTANT:
# We must run exec_stage01 with REAL exec, not fake_exec.
temp_globals = {"__builtins__": __builtins__}
exec(co1, temp_globals)

# Merge all variables from stage1 into main sandbox
sandbox.update(temp_globals)

print("[+] exec_stage01 loaded successfully.")
print(f"[+] Stage1 variables: {len(temp_globals.keys())}")

# ---- 2. RUN eval_stage02–22 (mid layers) ----
for i in range(2, 23):
    stage = STAGES / f"eval_stage{i:02d}.py"
    if stage.exists():
        print(f"[+] Running {stage.name} ...")
        code = stage.read_text()
        try:
            exec(code, sandbox)
        except Exception as e:
            print(f"[!] Stage {stage.name} error: {e}")

print("[+] Finished running mid layers.")

# ---- 3. RUN FINAL stage with fake_exec patched ----
print("[+] Running FINAL stage (eval_stage23.marshal)...")

co_final = marshal.loads(FINAL_STAGE.read_bytes())
try:
    exec(co_final, sandbox)
except Exception as e:
    print(f"[!] Final stage raised: {e}")

# ---- 4. SAVE captured result ----
if captured["src"] is None:
    print("[!] Nothing captured (exec(_) not reached)")
else:
    src = captured["src"]
    if isinstance(src, bytes):
        src = src.decode("utf-8", errors="ignore")
    elif not isinstance(src, str):
        src = repr(src)

    Path("final_stage.py").write_text(src, encoding="utf-8")
    print("[+] Saved final decoded payload to final_stage.py")

