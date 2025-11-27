import os
import re
import base64
import zlib
import marshal
from pathlib import Path
import sys

# Configuration
STAGES_DIR = Path("decoded_stages")
OUTPUT_FILE = "ObjectLogger.smali"

def extract_chunks_from_stages(directory):
    print(f"[*] Scanning {directory} for payload chunks...")
    
    chunks = []
    # Sort by filename to ensure correct order (02, 03, ... 22)
    files = sorted(directory.glob("eval_stage*.py"))
    
    if not files:
        print("[!] No stage files found.")
        return None

    for f in files:
        content = f.read_text(encoding="utf-8", errors="ignore")
        # Regex to find the string inside _algorithm(_system='STRING')
        # We accept single or double quotes
        matches = re.findall(r"_algorithm\(_system=['\"]([A-Za-z0-9+/=]+)['\"]\)", content)
        
        if matches:
            # There should only be one massive chunk per file
            # We take the largest one found in the file just to be safe
            chunk = max(matches, key=len)
            chunks.append(chunk)
            print(f"    -> {f.name}: Found chunk ({len(chunk)} chars)")
        else:
            # Sometimes it might be in a different format, check for just large strings
            fallback = re.findall(r"['\"]([A-Za-z0-9+/=]{100,})['\"]", content)
            if fallback:
                chunk = max(fallback, key=len)
                chunks.append(chunk)
                print(f"    -> {f.name}: Found chunk (fallback) ({len(chunk)} chars)")

    return "".join(chunks)

def decrypt_layer_standard(data):
    """Standard Algo: Reverse -> Base64 -> Zlib"""
    try:
        if isinstance(data, bytes):
            try:
                s = data.decode('utf-8')
            except:
                s = data.decode('latin-1')
        else:
            s = str(data)

        # 1. Reverse
        rev = s[::-1]
        
        # 2. Base64
        pad = len(rev) % 4
        if pad: rev += '=' * (4 - pad)
        b64 = base64.b64decode(rev)
        
        # 3. Zlib
        return zlib.decompress(b64)
    except:
        return None

def get_payload_from_code_object(binary_data):
    """Extracts the largest constant from a marshaled code object"""
    try:
        # Try loading as marshal
        try:
            co = marshal.loads(binary_data)
        except ValueError:
            # Skip header (16 bytes)
            co = marshal.loads(binary_data[16:])
            
        # Find largest string/byte constant
        candidates = [c for c in co.co_consts if isinstance(c, (bytes, str))]
        if not candidates: return None
        return max(candidates, key=len)
    except:
        return None

# --- MAIN EXECUTION ---

# 1. Reassemble the string from the 25 files
full_payload_string = extract_chunks_from_stages(STAGES_DIR)

if not full_payload_string:
    print("[!] Failed to reassemble payload.")
    sys.exit(1)

print(f"\n[*] Reassembled Payload Size: {len(full_payload_string)} chars")

# 2. Decrypt the first layer (String -> Bytecode)
print("[*] Decrypting Stage 1 (String -> Bytecode)...")
bytecode_data = decrypt_layer_standard(full_payload_string)

if not bytecode_data:
    print("[!] Failed to decrypt stage 1. Check chunk ordering.")
    sys.exit(1)

print("[+] Stage 1 Decrypted. Starting Recursive Unpacker...")

# 3. Recursive Loop
current_data = bytecode_data
layer = 1

while True:
    print(f"\n[*] Processing Bytecode Layer {layer}...", end="")
    
    # Extract payload from inside the bytecode
    payload = get_payload_from_code_object(current_data)
    
    if not payload:
        print(" [!] Failed to extract inner payload.")
        break

    # Ensure we work with bytes
    if isinstance(payload, str):
        payload_bytes = payload.encode('utf-8')
    else:
        payload_bytes = payload
        
    print(f" Size: {len(payload_bytes)} bytes.", end="")

    # Try Standard Decryption
    next_layer = decrypt_layer_standard(payload_bytes)

    if next_layer:
        print(" -> Decrypted (Standard).")
        current_data = next_layer
        layer += 1
    else:
        # If standard decryption fails, we hit the FINAL layer
        print("\n[!] Standard decryption failed. Attempting Final Decode (Base64)...")
        
        try:
            # Final layer is usually just Base64 (no reverse, no zlib)
            # Clean whitespace/nulls
            clean_payload = payload_bytes.strip(b'\x00\t\n\r ')
            final_code = base64.b64decode(clean_payload)
            
            print(f"\n[+] SUCCESS! Final Payload Extracted.")
            
            with open(OUTPUT_FILE, "wb") as f:
                f.write(final_code)
            
            print(f"[+] Saved to: {OUTPUT_FILE}")
            print("-" * 40)
            try:
                print(final_code.decode('utf-8')[:500] + "...")
            except:
                print("[Binary Data]")
            print("-" * 40)
            break
            
        except Exception as e:
            print(f"[-] Final decode failed: {e}")
            # Save raw just in case
            with open("final_layer_raw.bin", "wb") as f:
                f.write(payload_bytes)
            print("    Saved raw data to 'final_layer_raw.bin'")
            break
