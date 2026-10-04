from pathlib import Path
import re,json
source=Path(r'C:\Users\Administrator\.codex\attachments\7971d6f5-31ee-453f-90cd-c1d1b012e0c1\Pasted text.txt').read_text(encoding='utf-8-sig')
block=source.split('$ObfuscatorSignatures = [ordered]@{',1)[1].split('\n}',1)[0]
pairs=re.findall(r'"([^"\r\n]+)"\s*=\s*"([^"\r\n]+)"',block)
Path('src/scanner/ObfuscatorMarkers.hpp').write_text('#pragma once\n#include <utility>\n#include <string>\n#include <vector>\nnamespace scanner { inline const std::vector<std::pair<std::string,std::string>> ObfuscatorMarkers = {\n'+',\n'.join('{'+json.dumps(k.lower())+','+json.dumps(v)+'}' for k,v in pairs if len(k)>=5)+'\n}; }\n')
print('Loaded reference obfuscator markers:',sum(len(k)>=5 for k,v in pairs))
