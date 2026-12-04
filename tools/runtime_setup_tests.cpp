#include "gui/RuntimeSetup.hpp"
#include <iostream>
#include <stdexcept>
int main(){try{unsigned count=0;auto expect=[&](bool ok){++count;if(!ok)throw std::runtime_error("Runtime consent flow regression");};
 for(int scenario=0;scenario<5;++scenario){unsigned checks=0,prompts=0,installs=0,failures=0;
 const auto result=gui::EnsureRuntime([&]{++checks;return scenario==0||(scenario==2&&checks==2);},[&]{++prompts;return scenario!=1;},[&]{++installs;return scenario!=3;},[&]{++failures;});
 if(scenario==0)expect(result==gui::RuntimeSetupResult::Available&&checks==1&&!prompts&&!installs&&!failures);
 if(scenario==1)expect(result==gui::RuntimeSetupResult::Declined&&checks==1&&prompts==1&&!installs&&!failures);
 if(scenario==2)expect(result==gui::RuntimeSetupResult::Installed&&checks==2&&prompts==1&&installs==1&&!failures);
 if(scenario==3)expect(result==gui::RuntimeSetupResult::Failed&&checks==1&&prompts==1&&installs==1&&failures==1);
 if(scenario==4)expect(result==gui::RuntimeSetupResult::Failed&&checks==2&&prompts==1&&installs==1&&failures==1);
 }
 std::cout<<"PASS "<<count<<" runtime-present, No/no-install, Yes/reprobe, installation failure and missing-after-install checks; no installer executed\n";return 0;
 }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
