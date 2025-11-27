import zlib
import sys
import runpy

# 1. Save the original decompress function so we can still use it
_original_decompress = zlib.decompress

# 2. Define our "Spy" function
def hook_decompress(data, *args, **kwargs):
    print(f"\n[+] INTERCEPTED zlib.decompress call!")
    print(f"    Input size: {len(data)} bytes")
    
    # Let the real zlib do the decompression
    decompressed_data = _original_decompress(data, *args, **kwargs)
    
    print(f"    Output size: {len(decompressed_data)} bytes")
    
    # 3. Save the result to a file
    output_filename = "dumped_layer.py"
    try:
        # Try to decode it as text (Python source code)
        text_content = decompressed_data.decode('utf-8')
        with open(output_filename, "w", encoding="utf-8") as f:
            f.write(text_content)
        print(f"[+] SUCCESS: Decrypted source code saved to '{output_filename}'")
        
    except UnicodeDecodeError:
        # If it's not text, save it as binary
        output_filename = "dumped_layer.bin"
        with open(output_filename, "wb") as f:
            f.write(decompressed_data)
        print(f"[+] SAVED: Binary data saved to '{output_filename}'")

    # 4. Allow the script to continue (or exit here if you want to stop it)
    # We return the data so the original script doesn't crash immediately
    return decompressed_data

# 5. Install the hook
zlib.decompress = hook_decompress

print("[*] Hook installed. Launching x.pyc...")
print("-" * 40)

try:
    # 6. Run the target .pyc file
    # run_path is safer than exec because it handles pyc headers automatically
    runpy.run_path("x.pyc")
except Exception as e:
    print(f"\n[!] Execution stopped (expected): {e}")
    print("[*] Check your folder for 'dumped_layer.py'")
