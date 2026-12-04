#include "scanner/KnownModComponents.hpp"
#include <iostream>
#include <stdexcept>
int main(){try{using namespace scanner;unsigned checks=0;auto expect=[&](bool ok){++checks;if(!ok)throw std::runtime_error("component control");};
for(size_t i=0;i<KnownModComponentCohorts.size();++i){const auto& r=KnownModComponentCohorts[i];KnownModComponentReview review;
for(size_t n=0;n<3;++n){expect(KnownModComponentReview::CandidateSize(r.components[n].bytes));review.Observe(r.components[n].bytes,r.components[n].sha256);expect(review.Complete(i)==(n==2));}
for(size_t other=0;other<KnownModComponentCohorts.size();++other)expect(review.Complete(other)==(other==i));
KnownModComponentReview duplicate;for(int n=0;n<3;++n)duplicate.Observe(r.components[0].bytes,r.components[0].sha256);expect(!duplicate.Complete(i));
KnownModComponentReview changed;for(const auto& c:r.components)changed.Observe(c.bytes+1,c.sha256);expect(!changed.Complete(i));
KnownModComponentReview wrong;for(const auto& c:r.components)wrong.Observe(c.bytes,std::string(64,'0'));expect(!wrong.Complete(i));}
std::cout<<"PASS "<<checks<<" exact component size/hash, distinctness, incomplete and unrelated-cohort controls\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
