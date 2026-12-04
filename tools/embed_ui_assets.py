"""Embed exact UI bytes for the existing SDK string-encryption path."""
import argparse,hashlib
from pathlib import Path
ASSETS={301:"src/report/report.html",401:"assets/webui/index.html",402:"assets/webui/styles.css",403:"assets/webui/native.css",404:"assets/webui/app.js"}
ASSET_CHUNK_BYTES=2048
def main():
 p=argparse.ArgumentParser();p.add_argument("--root",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
 code=["// Generated from exact asset bytes. Do not edit."];manifest=["#pragma once","#include <array>","#include <cstddef>","struct UiAssetExpectation {int id;size_t size;std::array<unsigned char,32> hash;};","inline constexpr UiAssetExpectation UiAssetExpectations[] = {"]
 for identity,name in ASSETS.items():
  b=(a.root/name).read_bytes()
  if not b or b"\0" in b or len(b)>65534:raise ValueError("UI text must contain 1..65534 non-NUL bytes: "+name)
  # Keep each SDK call tied to one literal. A merged switch tail can hide a
  # branch's literal from the protector's static SDK-string discovery.
  code.append("__declspec(noinline) static std::string UiAsset"+str(identity)+"() { std::string result; result.reserve("+str(len(b))+");")
  for offset in range(0,len(b),ASSET_CHUNK_BYTES):
   chunk=b[offset:offset+ASSET_CHUNK_BYTES]
   code.append('result += ROOT_STRING("'+''.join('\\x%02x'%x for x in chunk)+'");')
  code.append("return result; }")
  manifest.append("{"+str(identity)+","+str(len(b))+",{"+','.join(str(x) for x in hashlib.sha256(b).digest())+"}},")
 code.extend(["std::string UiText(int id) { switch(id) {"]+["case "+str(identity)+": return UiAsset"+str(identity)+"();" for identity in ASSETS]+["default: return {};","} }"]);manifest.append("};")
 for name,lines in (("UiAssetData.inc",code),("UiAssetManifest.hpp",manifest)):
  dest=a.output/name;content="\n".join(lines)+"\n"
  if not dest.exists() or dest.read_text()!=content:dest.write_text(content,encoding="utf-8")
if __name__=="__main__":main()
