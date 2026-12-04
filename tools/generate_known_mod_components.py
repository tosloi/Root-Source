"""Generate exact class cohorts from independently reviewed, SHA-256-pinned archives.
Never imports or executes archive contents. The directory is a local evidence input.
"""
import argparse,hashlib,json,re,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parent.parent
SPECIAL={
 "67Client":["AimAssistModule","AutoCrystalModule","TriggerbotModule"],
 "Selene":["AimAssist","ShieldBreaker","TriggerBot"],
 "ForgeHax":["KillAura","Aimbot","XrayMod"],
 "KiwiClient":["Criticals","TriggerBot","XRay"],
 "Meteor Rejects":["AimAssist","AntiBot","AutoBedTrap"],
 "Trouser Streak":["AimBot","AdvancedItemESP","AirstrikePlus"],
 "Wurst":["AimAssistHack","AnchorAuraHack","AutoArmorHack"]}
def main():
 parser=argparse.ArgumentParser();parser.add_argument("samples",type=Path);args=parser.parse_args()
 known=json.loads((ROOT/"docs/KNOWN-MOD-ARCHIVES.json").read_text());sources={}
 for path in args.samples.rglob("*.jar"):
  digest=hashlib.sha256(path.read_bytes()).hexdigest()
  if any(row["sha256"]==digest for row in known):sources[digest]=path
 cohorts=[];omitted=[]
 for row in known:
  if row["sha256"]not in sources:raise RuntimeError("Missing pinned archive: "+row["name"])
  if row["name"]=="TrollHack":
   omitted.append({"name":row["name"],"reason":"Outer archive exposes a shared loader; do not identify a client from shared loader/library components."});continue
  with zipfile.ZipFile(sources[row["sha256"]])as z:
   classes=[i for i in z.infolist()if i.filename.endswith(".class")and "$"not in i.filename and 800<i.file_size<2*1024*1024]
   if row["name"]in SPECIAL:
    chosen=[]
    for name in SPECIAL[row["name"]]:
     matches=[i for i in classes if i.filename.endswith("/"+name+".class")]
     if len(matches)!=1:raise RuntimeError("Ambiguous/missing feature component: "+row["name"]+"/"+name)
     chosen+=matches
   else:
    chosen=sorted([i for i in classes if re.search(r"/(?:killaura|aimassist|triggerbot|autocrystal|crystalaura|aimbot|reach|autoclicker|criticals)\.class$",i.filename,re.I)],key=lambda i:i.filename)[:3]
   if len(chosen)!=3:raise RuntimeError("Need three distinct client feature components: "+row["name"])
   components=[{"resource":i.filename,"bytes":i.file_size,"sha256":hashlib.sha256(z.read(i)).hexdigest()}for i in chosen]
   if len({i["sha256"]for i in components})!=3:raise RuntimeError("Duplicate component content")
   cohorts.append({"name":row["name"],"release":row["release"],"archive_sha256":row["sha256"],"source":row["release"]if row["release"].startswith("https://")else row["repository"],"components":components})
 all_hashes=[c["sha256"]for r in cohorts for c in r["components"]]
 if len(set(all_hashes))!=len(all_hashes):raise RuntimeError("Component shared between client cohorts")
 manifest={"scope":"All three distinct complete parsed class identities must occur in the same archive. Identifies reviewed client feature content, not execution, intent, installed identity or historical replacement. ZIP names/order/compression and mod metadata are not selectors.","cohorts":cohorts,"omitted":omitted}
 (ROOT/"docs/KNOWN-MOD-COMPONENTS.json").write_text(json.dumps(manifest,indent=2)+"\n")
 lines=["#pragma once","#include <array>","#include <string_view>","#include <cstddef>","namespace scanner {","struct KnownModComponent {size_t bytes;std::string_view sha256;};","struct KnownModComponentCohort {std::string_view name;std::array<KnownModComponent,3> components;};",f"inline constexpr std::array<KnownModComponentCohort,{len(cohorts)}> KnownModComponentCohorts{{{{"]
 for r in cohorts:
  values=",".join('{'+str(c["bytes"])+',"'+c["sha256"]+'"}'for c in r["components"])
  lines.append('{"'+r["name"]+'",{{'+values+'}}},')
 lines += ["}};", "struct KnownModComponentReview {", " std::array<unsigned,KnownModComponentCohorts.size()> matched{};", " static bool CandidateSize(size_t bytes){for(const auto& r:KnownModComponentCohorts)for(const auto& c:r.components)if(c.bytes==bytes)return true;return false;}"," void Observe(size_t bytes,std::string_view hash){for(size_t i=0;i<KnownModComponentCohorts.size();++i)for(size_t n=0;n<3;++n){const auto& c=KnownModComponentCohorts[i].components[n];if(bytes==c.bytes&&hash==c.sha256)matched[i]|=1u<<n;}}", " bool Complete(size_t index)const{return index<matched.size()&&matched[index]==7;}", "};", "}"]
 content="\n".join(lines)+"\n"
 content=content.replace("#pragma once", '#pragma once\n#include "protection/ProtectedString.hpp"').replace("inline constexpr ","inline const ")
 content="\n".join(line if line.startswith("#") else re.sub(r'"(?:\\.|[^"\\])*"',lambda m:"ROOT_CSTR("+m[0]+")",line) for line in content.split("\n"))
 (ROOT/"src/scanner/KnownModComponents.hpp").write_text(content)
 print("Generated",len(cohorts),"exact three-component cohorts; shared-loader archive deliberately excluded")
if __name__=="__main__":main()
