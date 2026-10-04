import os
import re
import sys

sys.stdout.reconfigure(encoding='utf-8', errors='backslashreplace')

path = r'C:\Users\Administrator\Desktop\decompiled cheats\whoami-1.0.jar_Decompiler.com\me\foksha\whoami\WhoamiClient.java'
with open(path, 'r', encoding='utf-8', errors='ignore') as f:
    text = f.read()

print(f"File: {path}")
print(f"Size: {len(text)} bytes")

# 1. Unicode escaped strings
pattern = re.compile(r'"((?:\\u[0-9a-fA-F]{4})+)"')
matches = pattern.findall(text)
print(f"\n--- Found {len(matches)} unicode-escaped strings ---")
for m in sorted(set(matches)):
    try:
        decoded = m.encode('utf-8').decode('unicode_escape')
        print(f"Raw: {m}")
        print(f"Decoded: {decoded}")
        # normalize mathematical alphanumeric symbols
        normalized = ""
        for ch in decoded:
            cp = ord(ch)
            # Mathematical bold / double-struck / fraktur / monospace etc.
            # Double-struck capital: 0x1D538 - 0x1D550 (with gaps)
            # Double-struck small: 0x1D552 - 0x1D56B
            if 0x1D538 <= cp <= 0x1D550:
                normalized += chr(ord('A') + (cp - 0x1D538))
            elif 0x1D552 <= cp <= 0x1D56B:
                normalized += chr(ord('a') + (cp - 0x1D552))
            else:
                normalized += ch
        print(f"Normalized: {normalized}\n")
    except Exception as e:
        print(f"Error decoding {m}: {e}")

# 2. Look for other string patterns / encryptions
print("\n--- Character array new String(...) occurrences ---")
char_arrays = re.findall(r'new\s+String\s*\(\s*new\s+char\[\]\s*\{([^}]+)\}\s*\)', text)
for ca in set(char_arrays):
    chars = [c.strip().strip("'") for c in ca.split(',')]
    s = "".join(chars)
    print(f"char[]: {ca} -> '{s}'")

# 3. Look for XOR or Base64 or byte arrays or reflection
print("\n--- Byte array / reflection / class loading ---")
reflections = re.findall(r'Class\.forName\s*\([^)]+\)', text)
for r in set(reflections):
    print(f"Reflection: {r}")

getMethod_calls = re.findall(r'getMethod\s*\([^)]+\)', text)
for gm in set(getMethod_calls):
    print(f"getMethod: {gm}")

# 4. Look for all inner classes and their super classes
print("\n--- Inner Classes ---")
classes = re.findall(r'(?:public|private|protected)?\s*(?:static)?\s*(?:final)?\s*class\s+(\w+)(?:\s+extends\s+(\w+))?', text)
for c in classes:
    print(f"Class: {c[0]} extends {c[1]}")
