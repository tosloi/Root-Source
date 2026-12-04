"""Exercise the production archive scanner with inert class bytes; never load Java."""
import base64, gzip, io, json, pathlib, subprocess, sys, zipfile
root=pathlib.Path(sys.argv[1]).resolve()
scanner=pathlib.Path(sys.argv[2]).resolve()
fixtures=root/'aim-classes'
def archive(members):
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,'w',zipfile.ZIP_DEFLATED) as out:
        for name,data in members.items(): out.writestr(name,data)
    return stream.getvalue()
metadata=b'{"schemaVersion":1,"id":"root_owned_coverage","version":"1"}'
results=[]
new_routes='--envelopes' in sys.argv
baseline='--baseline' in sys.argv
for positive in (True,False):
    code=(fixtures/('positive.class' if positive else 'negative.class')).read_bytes()
    inner=archive({'fixture/Unlabelled.class':code})
    routes={
      'fabric-jar-in-jar':{'fabric.mod.json':b'{"schemaVersion":1,"id":"root_owned_coverage","version":"1","jars":[{"file":"META-INF/jars/part.jar"}]}','META-INF/jars/part.jar':inner},
      'forge-jarjar':{'META-INF/jarjar/metadata.json':b'{"jars":[]}','META-INF/jarjar/part.jar':inner},
      'disguised-resource':{'assets/icon.png':inner},
      'base64-resource':{'assets/data.dat':base64.b64encode(inner)},
      'gzip-resource':{'assets/data.bin':gzip.compress(inner,mtime=0)}
    }
    if new_routes:
        routes={
          'xor-resource':{'assets/data.dat':bytes(b^0xa7 for b in inner)},
          'hex-resource':{'assets/data.dat':inner.hex().encode('ascii')},
          'base64-gzip-resource':{'assets/data.dat':base64.b64encode(gzip.compress(inner,mtime=0))},
          'gzip-base64-resource':{'assets/data.dat':gzip.compress(base64.b64encode(inner),mtime=0)},
          'prefixed-zip-resource':{'assets/data.dat':b'ROOT-OWNED-CONTAINER\n'+inner}
        }
    for route,members in routes.items():
        folder=root/('positive-' if positive else 'negative-')/route
        (folder/'mods').mkdir(parents=True,exist_ok=True)
        if 'fabric.mod.json' not in members:members['fabric.mod.json']=metadata
        (folder/'mods'/'outer.jar').write_bytes(archive(members))
        run=subprocess.run([str(scanner),'--inspect',str(folder)],capture_output=True,text=True,timeout=60)
        (folder/'scan.txt').write_text(run.stdout+run.stderr,encoding='utf-8')
        found='Aim-assist code pattern (review) | ' in run.stdout
        assert run.returncode==0 and found==(positive and not baseline),(route,positive,run.stdout,run.stderr)
        if not positive:assert not any(' | ' in line for line in run.stdout.splitlines()),('unexpected negative finding',route,run.stdout)
        results.append({'route':route,'positive':positive,'aim_pattern':found,'exit_code':run.returncode})
(root/('nested-envelope-baseline.json' if baseline else 'nested-envelope-results.json' if new_routes else 'nested-aim-results.json')).write_text(json.dumps(results,indent=2))
print('PASS five '+('new envelope' if new_routes else 'existing nested-archive')+' production routes; '+('baseline misses reproduced' if baseline else 'positive/negative controls')+'; no class bytes executed')
