#include "scanner/JvmObserverHistory.hpp"
#include <iostream>
#include <stdexcept>
int main(int argc,char**argv){try{using Json=nlohmann::json;unsigned checks=0;auto expect=[&](bool ok){++checks;if(!ok)throw std::runtime_error("history control");};
 expect(scanner::BoundedObserverJson("{\"value\":\"escaped \\\" text\"}"));
 expect(!scanner::BoundedObserverJson(std::string(17,'[')+std::string(17,']')));
 expect(!scanner::BoundedObserverJson("{\"value\":1"));
 auto header=Json{{"kind","header"},{"schema",1},{"pid",123},{"birth",456},{"sequence",1}};
 scanner::JvmObserverReview wrong;expect(!wrong.Consume(header,124,456));scanner::JvmObserverReview replay;expect(!replay.Consume(header,123,457));
 scanner::JvmObserverReview good;expect(good.Consume(header,123,456));expect(good.Consume(Json{{"kind","class_prepared"},{"sequence",2},{"tag",1},{"signature","LFixture;"}},123,456));expect(good.Consume(Json{{"kind","class_object_freed"},{"sequence",3},{"tag",1}},123,456));expect(good.classes==1&&good.reclaimed==1);
 expect(!good.Consume(Json{{"kind","class_object_freed"},{"sequence",4},{"tag",1}},123,456));
 scanner::JvmObserverReview unknown;expect(unknown.Consume(header,123,456));expect(!unknown.Consume(Json{{"kind","class_object_freed"},{"sequence",2},{"tag",9}},123,456));
 scanner::JvmObserverReview gap;expect(gap.Consume(header,123,456));expect(!gap.Consume(Json{{"kind","limit"},{"sequence",3}},123,456));
 scanner::JvmObserverReview code;expect(code.Consume(header,123,456));expect(code.Consume(Json{{"kind","class_code_review"},{"sequence",2},{"class","fixture/Review"},{"attack",true},{"rotation",false}},123,456));expect(code.combatClasses.size()==1&&code.rotationClasses.empty());
 expect(code.Consume(Json{{"kind","code_limit"},{"sequence",3}},123,456));expect(code.errors==1&&code.combatClasses.size()==1);
 if(argc>1){auto pid=std::stoul(argv[1]);HANDLE p=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);expect(p!=nullptr);scanner::ScanSummary summary;std::atomic<bool> cancel{};scanner::ReviewJvmObserverHistory(p,summary,cancel);CloseHandle(p);if(argc>2){expect(summary.detections.size()==2);for(const auto& d:summary.detections)expect(d.message.starts_with("Recorded class-load"));}else{expect(summary.detections.empty());expect(summary.activity[1].count>0);}
 expect(summary.activity.size()==2);expect(summary.activity[0].count>0);}
 std::cout<<"PASS "<<checks<<" session binding, replay/gap/reclamation controls and no automatic cheat verdict\n";return 0;
 }catch(const std::exception&e){std::cerr<<e.what();return 1;}}
