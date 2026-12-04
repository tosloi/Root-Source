import com.sun.tools.attach.VirtualMachine;
import java.nio.file.*;
public final class RootOwnedAttach {
 public static void main(String[] args)throws Exception{
  if(args.length!=3||!Path.of(args[1]).getFileName().toString().equals("RootOwnedAgent.jar"))throw new IllegalArgumentException("owned fixture only");
  var target=ProcessHandle.of(Long.parseLong(args[0])).orElseThrow();var ownParent=ProcessHandle.current().parent().orElseThrow();
  if(target.parent().orElseThrow().pid()!=ownParent.pid()||!target.info().command().orElse("").toLowerCase().endsWith("\\java.exe"))throw new IllegalArgumentException("target must be sibling owned Java process; fixture launch is checked by parent harness");
  var vm=VirtualMachine.attach(args[0]);try{vm.loadAgent(args[1],args[2]);}finally{vm.detach();}
 }
}
