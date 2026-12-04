import java.lang.instrument.*;
import java.lang.invoke.*;
import java.io.*;
import java.nio.file.*;
public final class RootOwnedAgent {
 static final class Loader extends ClassLoader {Class<?> create(byte[] b){return defineClass(null,b,0,b.length);}}
 static byte[] make(String name,int value)throws Exception{
  var b=new ByteArrayOutputStream();var d=new DataOutputStream(b);d.writeInt(0xcafebabe);d.writeShort(0);d.writeShort(49);d.writeShort(8);
  d.writeByte(1);d.writeUTF(name);d.writeByte(7);d.writeShort(1);d.writeByte(1);d.writeUTF("java/lang/Object");d.writeByte(7);d.writeShort(3);
  for(var s:new String[]{"value","()I","Code"}){d.writeByte(1);d.writeUTF(s);}
  for(var x:new int[]{0x21,2,4,0,0,1,9,5,6,1,7})d.writeShort(x);
  d.writeInt(15);d.writeShort(1);d.writeShort(0);d.writeInt(3);d.writeByte(0x10);d.writeByte(value);d.writeByte(0xac);d.writeShort(0);d.writeShort(0);d.writeShort(0);return b.toByteArray();
 }
 public static void agentmain(String options,Instrumentation inst)throws Exception{
  var args=options.split("\\|",2);if(args.length!=2)throw new IllegalArgumentException("owned options");
  var mode=args[0];Class<?> type=null;int before=0,value=0;boolean hidden=false;
  switch(mode){
   case "noop":break;
   case "array":type=new Loader().create(make("RootOwnedArrayMarker",41));value=(Integer)type.getMethod("value").invoke(null);break;
   case "hidden":type=MethodHandles.lookup().defineHiddenClass(make("RootOwnedHiddenMarker",42),true).lookupClass();hidden=type.isHidden();value=(Integer)type.getMethod("value").invoke(null);break;
   case "redefine":type=new Loader().create(make("RootOwnedMutableMarker",41));before=(Integer)type.getMethod("value").invoke(null);inst.redefineClasses(new ClassDefinition(type,make("RootOwnedMutableMarker",43)));value=(Integer)type.getMethod("value").invoke(null);break;
   default:throw new IllegalArgumentException("only owned fixture modes");
  }
  var name=type==null?"":type.getName();var text="{\"mode\":\""+mode+"\",\"before\":"+before+",\"value\":"+value+",\"hidden\":"+hidden+",\"class\":\""+name+"\",\"pid\":"+ProcessHandle.current().pid()+",\"payload_file_written\":false}";
  Files.writeString(Path.of(args[1]),text,StandardOpenOption.CREATE_NEW);
 }
}
