from pathlib import Path
import re,json
source=Path(r'C:\Users\Administrator\.codex\attachments\ff8eabe8-8082-4d0a-93dc-21adda086b1c\Pasted text.txt').read_text(encoding='utf-8-sig')
items=re.findall(r'"([^"\r\n]*)"',source)
unique={}
for text in items:
    text=text.replace('`$','$').replace('``','`')
    key=''.join(c.lower() if 'A'<=c<='Z' else c for c in text)
    if text and key not in unique: unique[key]=text
Path('src/scanner/UserSignatures.hpp').write_text('#pragma once\n#include <string>\n#include <vector>\nnamespace scanner {\ninline const std::vector<std::string> UserSignatures = {\n'+',\n'.join('    '+json.dumps(v,ensure_ascii=False) for v in unique.values())+'\n};\n}\n',encoding='utf-8')
print(f'Imported {len(items)} entries, {len(unique)} unique case-insensitive signatures')
p=Path('src/scanner/MemoryScanner.cpp');s=p.read_text().replace('#include "scanner/SignatureMatcher.hpp"','#include "scanner/SignatureMatcher.hpp"\n#include "scanner/UserSignatures.hpp"')
s=s.replace('    // Strings of Generic Cheats go here // Example: "Auto Crystal"','')
s=s.replace('const std::vector<std::string> kYellowDetections = {\n\n};','const std::vector<std::string> kYellowDetections = UserSignatures;')
# Uniform review severity for user-supplied broad terms, no invented confirmation.
s=s.replace('        if (IsObfuscationSignature(low)) {','        if (kYellowLookup.find(sig) != kYellowLookup.end()) {\n            sev = Severity::Warning;\n        } else if (IsObfuscationSignature(low)) {')
s=s.replace('Signature coverage: Meteor and Wurst class names; other clients and renamed classes may not match.','User-supplied string matches require review; common method names can occur in legitimate mods. Stored hit addresses are capped at 256 per rule per worker; counts include all occurrences.')
p.write_text(s)
