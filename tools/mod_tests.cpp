#ifdef ROOT_USE_VMP
#include "protection/Integrity.hpp"
#endif
#include "scanner/ModScanner.hpp"
#include "scanner/ObfuscatorMarkers.hpp"
#include <miniz.h>
#include <iostream>
#include <fstream>
#include <stdexcept>
#include "mod_fixtures.hpp"
int main(int argc,char** argv) {try{
#ifdef ROOT_USE_VMP
 if(!protection::Initialize()||!protection::Healthy())throw std::runtime_error("Owned executor fixture integrity unavailable");
 struct StopProtection {~StopProtection(){protection::Shutdown();}} stopProtection;
#endif

    if(scanner::MatchesObfuscatorMarker("org/json/jsonstringer","stringer")||
       scanner::MatchesObfuscatorMarker("mystringerhelper","stringer")||
       scanner::MatchesObfuscatorMarker("notdev/skidfuscatorx/test","dev/skidfuscator"))throw std::runtime_error("Obfuscator substring collision");
    if(!scanner::MatchesObfuscatorMarker("com/licel/stringer/helper","com/licel/stringer")||
       !scanner::MatchesObfuscatorMarker("dev/skidfuscator/test","dev/skidfuscator"))throw std::runtime_error("Structured obfuscator context lost");
    mod_fixture::Owned ownedFixtures;
    std::string fixtureDir;
    if(argc>=2)fixtureDir=argv[1];else {ownedFixtures.Create();fixtureDir=ownedFixtures.root.string();}
    if(fixtureDir=="--inspect" && argc==3) {
        scanner::ScanSummary actual;std::atomic<bool> cancel=false;
        scanner::ScanMods("javaw.exe --gameDir \""+std::string(argv[2])+"\"",actual,cancel);
        for(const auto& d:actual.detections)std::cout<<d.message<<" | "<<d.sourceFile<<"\n";
        for(const auto& a:actual.activity)std::cout<<"Activity: "<<a.code<<" "<<a.status<<" "<<a.count<<"\n";
        for(const auto& note:actual.notes)std::cout<<note<<"\n";
        return 0;
    }
    std::string command="javaw.exe --gameDir \""+fixtureDir+"\"";
    auto paths=scanner::DiscoverModPaths(command+" -cp \"C:\\launcher\\fabric-loader.jar;C:\\launcher\\minecraft.jar\"");
    if(paths.size()!=1)throw std::runtime_error("Path discovery failed");
    scanner::ScanSummary summary;std::atomic<bool> cancel=false;
    scanner::ScanMods(command,summary,cancel);
    bool deepNested=false;
    bool obf=false,match=false,nested=false,bad=false,manifest=false,capability=false,marker=false;
    for(const auto& d:summary.detections) {
        if(d.sourceFile.find("namespace-only.jar")!=std::string::npos)throw std::runtime_error("Package/config name alone flagged as a ghost client");
        if(d.sourceFile.find("clean.jar")!=std::string::npos)throw std::runtime_error("Clean fixture flagged");
        if(d.sourceFile.find("unicode.jar")!=std::string::npos)throw std::runtime_error("Unicode-only fixture flagged");
        if(d.message.find("Possible obfuscation")!=std::string::npos)obf=true;
        if(d.message.starts_with("Mod string match:"))throw std::runtime_error("Generic string incorrectly promoted to finding");
        
        if(d.message=="Java agent capability in manifest") {
            manifest=true;
            if(d.evidence.find("false")!=std::string::npos)throw std::runtime_error("Disabled agent capability flagged");
        }
        if(d.message=="Mod capability combination (review)")throw std::runtime_error("Generic API combination promoted to finding");
        if(d.message.starts_with("Possible obfuscator reference: "))throw std::runtime_error("Obfuscator reference promoted to finding");
        if(d.evidence.empty())throw std::runtime_error("Missing evidence");
        if(d.fileHash.size()!=64)throw std::runtime_error("Missing SHA256");
    }
    for(const auto& n:summary.notes) {
        if(n.find("Mod capability combination (review)")!=std::string::npos)capability=true;
        if(n.find("Possible obfuscator reference: Skidfuscator")!=std::string::npos)marker=true;
        if(n.find("filename-only.jar")!=std::string::npos&&n.find("dense short-name pattern")!=std::string::npos)throw std::runtime_error("Misleading short filenames counted as obfuscated class names");
        if(n.find("Possible obfuscation: dense short-name pattern")!=std::string::npos)obf=true;
        if(n.find("Java agent capability in manifest")!=std::string::npos)manifest=true;
        if(n.find("Unreadable mod archive")!=std::string::npos)bad=true;
        if(n.find("Informational mod string: AimAssist")!=std::string::npos)match=true;
        if(n.find("!inside.jar")!=std::string::npos)nested=true;
        if(n.find("deep-nested.jar!")!=std::string::npos&&n.find("fixture/Nested.class")!=std::string::npos)deepNested=true;
    }
    if(!scanner::DiscoverModPaths("javaw.exe -cp C:\\launcher\\fabric-loader.jar").empty())throw std::runtime_error("Classpath incorrectly treated as mod source");
    if(!deepNested)throw std::runtime_error("Deep nested class was not inspected");
    if(!obf||!match||!nested||!bad||!manifest||!capability||!marker)throw std::runtime_error("Missing expected result: obf="+std::to_string(obf)+", match="+std::to_string(match)+", nested="+std::to_string(nested)+", bad="+std::to_string(bad)+", manifest="+std::to_string(manifest)+", capability="+std::to_string(capability)+", marker="+std::to_string(marker));

    // Modrinth & Hiding DLLs Test Fixture
    {
        std::filesystem::path mockModrinth = "build/modrinth-fixture";
        std::filesystem::create_directories(mockModrinth / "mods");
        std::filesystem::create_directories(mockModrinth / "natives");

        // 1. Disguised DLL (.jar extension with MZ header)
        {
            std::ofstream f(mockModrinth / "mods" / "disguised_cheat.jar", std::ios::binary);
            char mz[64] = { 'M', 'Z', 0 };
            f.write(mz, sizeof(mz));
        }

        // 2. Raw cheat DLL in mods directory
        {
            std::ofstream f(mockModrinth / "mods" / "vape_loader.dll", std::ios::binary);
            std::string content = "MZ"; content.resize(64, '\0');
            content += "vape_client_injector_payload";
            f.write(content.data(), content.size());
        }

        // 3. Raw cheat DLL in natives directory
        {
            std::ofstream f(mockModrinth / "natives" / "drip_hook.dll", std::ios::binary);
            std::string content = "MZ"; content.resize(64, '\0');
            content += "driplite_hook_native";
            f.write(content.data(), content.size());
        }

        // A common library filename must not suppress the same static marker.
        {
            std::ofstream f(mockModrinth / "natives" / "lwjgl.dll", std::ios::binary);
            f << "MZdriplite_hook_native";
        }
        // Ordinary capabilities and a client-looking filename stay contextual.
        {
            std::ofstream f(mockModrinth / "natives" / "vape_named_benign.dll", std::ios::binary);
            f << "MZJNI_GetCreatedJavaVMs Agent_OnAttach keyauth eauth";
        }
        scanner::ScanSummary mSummary;
        std::atomic<bool> mCancel = false;
        scanner::ScanMods("javaw.exe --gameDir \"" + mockModrinth.string() + "\"", mSummary, mCancel);

        bool foundDisguised = false;
        bool foundVapeInMods = false;
        bool foundDripInNatives = false;

        if(!mSummary.detections.empty())throw std::runtime_error("MZ prefixes or native marker strings became mod cheat findings");
        bool renamedFound=false,capabilityFlag=false;
        for(const auto& note:mSummary.notes){
            foundDisguised|=note.find("Native content under archive extension (context)")!=note.npos;
            foundVapeInMods|=note.find("Native client indicator in mod/profile file (review): vape")!=note.npos;
            foundDripInNatives|=note.find("Native client indicator in mod/profile file (review): driplite")!=note.npos;
            renamedFound|=note.find("lwjgl.dll")!=note.npos&&note.find("static naming/capability")!=note.npos;
        }
        if(!renamedFound||capabilityFlag)throw std::runtime_error("Native name-independent context missing");
        std::filesystem::remove_all(mockModrinth);

        if (!foundDisguised) throw std::runtime_error("Failed to detect disguised PE DLL (.jar with MZ magic)");
        if (!foundVapeInMods) throw std::runtime_error("Failed to detect raw cheat DLL in mods folder");
        if (!foundDripInNatives) throw std::runtime_error("Failed to detect raw cheat DLL in natives folder");
    }

    // 4. Embedded Bytecode Mapper / Native Mod Injector in Archive Test Fixture
    {
        std::filesystem::path mockMapperMod = "build/mapper-fixture";
        std::filesystem::create_directories(mockMapperMod / "mods");
        std::filesystem::path mapperJarPath = mockMapperMod / "mods" / "mapper_mod.jar";

        mz_zip_archive zip{};
        mz_zip_writer_init_file(&zip, mapperJarPath.string().c_str(), 0);

        // Add fabric metadata
        std::string fabricJson = "{\"schemaVersion\":1,\"id\":\"mapper_test\",\"version\":\"1.0.0\"}";
        mz_zip_writer_add_mem(&zip, "fabric.mod.json", fabricJson.data(), fabricJson.size(), MZ_DEFAULT_COMPRESSION);

        // Add embedded native PE DLL with JNI export
        std::string nativeDll = "MZ"; nativeDll.resize(128, '\0');
        *reinterpret_cast<uint32_t*>(nativeDll.data() + 0x3C) = 64;
        nativeDll[64] = 'P'; nativeDll[65] = 'E'; nativeDll[66] = '\0'; nativeDll[67] = '\0';
        nativeDll += "jni_getcreatedjavavms attachcurrentthread freelibraryandexitthread";
        mz_zip_writer_add_mem(&zip, "natives/loader.dll", nativeDll.data(), nativeDll.size(), MZ_DEFAULT_COMPRESSION);

        // Add embedded mod JAR
        mz_zip_archive nestedZip{};
        mz_zip_writer_init_heap(&nestedZip, 0, 4096);
        std::string dummyClass = "\xCA\xFE\xBA\xBE\x00\x00\x00\x41";
        mz_zip_writer_add_mem(&nestedZip, "com/cheat/mod/Payload.class", dummyClass.data(), dummyClass.size(), MZ_DEFAULT_COMPRESSION);
        void* nestedBuf = nullptr; size_t nestedSize = 0;
        mz_zip_writer_finalize_heap_archive(&nestedZip, &nestedBuf, &nestedSize);
        mz_zip_writer_add_mem(&zip, "assets/payload.jar", nestedBuf, nestedSize, MZ_DEFAULT_COMPRESSION);
        mz_zip_writer_end(&nestedZip);

        mz_zip_writer_finalize_archive(&zip);
        mz_zip_writer_end(&zip);

        scanner::ScanSummary mapperSummary;
        std::atomic<bool> mapperCancel = false;
        scanner::ScanMods("javaw.exe --gameDir \"" + mockMapperMod.string() + "\"", mapperSummary, mapperCancel);

        bool foundMapperArchive = false;
        bool foundEmbeddedNative = false;
        for (const auto& d : mapperSummary.detections) {
            if (d.message.find("Embedded Bytecode Mapper / Native Mod Injector in Archive") != std::string::npos ||
                d.message.find("Embedded Native Cheat DLL") != std::string::npos)throw std::runtime_error("Native/JNI capabilities falsely promoted to cheats");
        }
        for(const auto& note:mapperSummary.notes){
            foundMapperArchive|=note.find("native bytes and a secondary archive/class-loading")!=std::string::npos;
            foundEmbeddedNative|=note.find("native-candidate resource")!=std::string::npos&&note.find("natives/loader.dll")!=std::string::npos;
        }

        std::filesystem::remove_all(mockMapperMod);

        if (!foundMapperArchive) throw std::runtime_error("Failed to detect Embedded Bytecode Mapper / Native Mod Injector in Archive");
        if (!foundEmbeddedNative) throw std::runtime_error("Failed to detect Embedded Native Cheat DLL in Mod: natives/loader.dll");
    }

    // 5. Waverly Triggerbot & Mojang-Mapped Triggerbot Capability Test Fixture
    {
        auto makeClass = [](const std::vector<std::string>& strings) {
            std::string bytes;
            bytes += "\xCA\xFE\xBA\xBE";
            bytes += std::string("\x00\x00\x00\x3D", 4);
            uint16_t cpCount = static_cast<uint16_t>(strings.size() + 1);
            bytes += static_cast<char>((cpCount >> 8) & 0xFF);
            bytes += static_cast<char>(cpCount & 0xFF);
            for (const auto& s : strings) {
                bytes += '\x01';
                uint16_t len = static_cast<uint16_t>(s.size());
                bytes += static_cast<char>((len >> 8) & 0xFF);
                bytes += static_cast<char>(len & 0xFF);
                bytes += s;
            }
            bytes += std::string(6, '\0');
            bytes += std::string("\x00\x00", 2);
            bytes += std::string("\x00\x00", 2);
            bytes += std::string("\x00\x00", 2);
            bytes += std::string("\x00\x00", 2);
            return bytes;
        };

        std::filesystem::path mockWaverly = "build/waverly-fixture";
        std::filesystem::create_directories(mockWaverly / "mods");
        std::filesystem::path jarPath = mockWaverly / "mods" / "utilitymod.jar";

        mz_zip_archive zip{};
        mz_zip_writer_init_file(&zip, jarPath.string().c_str(), 0);

        std::string fabricJson = "{\"schemaVersion\":1,\"id\":\"waverly_utility\",\"version\":\"1.0.0\"}";
        mz_zip_writer_add_mem(&zip, "fabric.mod.json", fabricJson.data(), fabricJson.size(), MZ_DEFAULT_COMPRESSION);

        // Class 1: Exactly the user's ClientHandler with innocuous names
        std::vector<std::string> waverlyStrings = {
            "com/waverly/utilitymod/ClientHandler",
            "net/fabricmc/api/ClientModInitializer",
            "key.waverly.slotone", "category.waverly",
            "crosshairTarget", "getAttackCooldownProgress", "attackEntity",
            "LivingEntity", "swingHand"
        };
        std::string waverlyBytes = makeClass(waverlyStrings);
        mz_zip_writer_add_mem(&zip, "com/waverly/utilitymod/ClientHandler.class", waverlyBytes.data(), waverlyBytes.size(), MZ_DEFAULT_COMPRESSION);

        // Class 2: Mojang-mapped triggerbot
        std::vector<std::string> mojangStrings = {
            "com/stealth/mod/CombatHelper",
            "hitResult", "getAttackStrengthScale", "attack", "LivingEntity"
        };
        std::string mojangBytes = makeClass(mojangStrings);
        mz_zip_writer_add_mem(&zip, "com/stealth/mod/CombatHelper.class", mojangBytes.data(), mojangBytes.size(), MZ_DEFAULT_COMPRESSION);

        mz_zip_writer_finalize_archive(&zip);
        mz_zip_writer_end(&zip);

        scanner::ScanSummary wSummary;
        std::atomic<bool> wCancel = false;
        scanner::ScanMods("javaw.exe --gameDir \"" + mockWaverly.string() + "\"", wSummary, wCancel);

        bool foundWaverly = false;
        bool foundMojang = false;
        for (const auto& d : wSummary.detections) {
            if(d.message=="Detected triggerbot combat logic")throw std::runtime_error("API names promoted to a cheat finding");
        }
        for (const auto& note : wSummary.notes) {
            if (note.find("Combat API references")!=std::string::npos && note.find("ClientHandler") != std::string::npos) {
                foundWaverly = true;
            }
            if (note.find("Combat API references")!=std::string::npos && note.find("CombatHelper") != std::string::npos) {
                foundMojang = true;
            }
        }

        std::filesystem::remove_all(mockWaverly);

        if (!foundWaverly) throw std::runtime_error("Failed to detect Waverly ClientHandler triggerbot");
        if (!foundMojang) throw std::runtime_error("Failed to detect Mojang-mapped triggerbot");
    }

#ifdef ROOT_USE_VMP
 if(!protection::VerifyNow()||!protection::Healthy())throw std::runtime_error("Owned executor fixture final integrity failed");
#endif
    std::cout<<"PASS: path discovery, supplied rule, short-name heuristic, clean fixture, nested JAR, malformed archive, Modrinth disguised PE & natives DLL, mapper archive, waverly triggerbot & mojang mappings, evidence.\n";
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
