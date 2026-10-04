from pathlib import Path
p=Path('src/scanner/MemoryScanner.cpp');s=p.read_text().replace('#include "scanner/ModScanner.hpp"','#include "scanner/ModScanner.hpp"\n#include "scanner/ModuleChecks.hpp"')
s=s.replace('    m_stage.store(Stage::Preparing);','    m_stage.store(Stage::Preparing);\n    const auto initialModules=SnapshotModules(pid);')
s=s.replace('    m_stage.store(Stage::Services);','    if(!m_cancel.load()) {\n        m_stage.store(Stage::Modules);\n        CheckModuleChanges(pid,initialModules,finalSummary,ReadJvmCommandLine);\n    }\n    m_stage.store(Stage::Services);')
s=s.replace('        case Stage::Services:', '        case Stage::Modules: return "Checking DLL changes and related processes...";\n        case Stage::Services:');p.write_text(s)
p=Path('src/scanner/MemoryScanner.hpp');s=p.read_text().replace('Jvm, Mods, Services','Jvm, Mods, Modules, Services');p.write_text(s)
p=Path('CMakeLists.txt');s=p.read_text().replace('src/scanner/ModScanner.cpp src/report','src/scanner/ModScanner.cpp src/scanner/ModuleChecks.cpp src/report');p.write_text(s)
