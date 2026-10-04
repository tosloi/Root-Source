exec(open('tools/make_mod_fixtures.py',encoding='utf-8').read())
(root/'capability.jar').write_bytes(jar([('META-INF/MANIFEST.MF',b'Manifest-Version: 1.0\r\nPremain-Class: example.Agent\r\nCan-Redefine-Classes: false\r\n'),('example/Capability.class',cls('example/Capability',['getCodeSource','java/io/FileOutputStream','openStream','dev/skidfuscator/Test']))]))
(root/'unicode.jar').write_bytes(jar([('例/正常.class',cls('example/OrdinaryMod',['hello world']))]))
