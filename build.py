"""Build the self-contained Linux launcher. Build-time inputs are listed explicitly."""
import base64,json
from pathlib import Path
ROOT=Path(__file__).resolve().parent
def read(name):return (ROOT/'app'/name).read_text('utf8')
def asset(name):return base64.b64encode((ROOT/'assets'/name).read_bytes()).decode()
def build():
    icon=base64.b64encode(b'<!-- Holly Field -->\n'+(ROOT/'assets/mark.svg').read_bytes()).decode()
    images={k:asset(k+'.webp') for k in ('Trace','Dawn','Pulse','Original')}
    voice=json.loads((ROOT/'assets/voice.json').read_text('utf8'))
    js='\n'.join(read(f+'.js') for f in ('report','deck','holly_player','narrate','holly_light','art'))
    js=js.replace('__BANK__',json.dumps(voice)).replace('__PORTRAITS__',json.dumps(images))
    assert '</script' not in js.lower()
    css=read('style.css')+'\n'+read('art.css')
    html=read('report.html').replace('__CSS__',css).replace('__ICON__','data:image/svg+xml;base64,'+icon)
    html=html.replace('<img src="__FACE__" alt="">','<img alt=""><canvas id="shafts" aria-hidden="true"></canvas>')
    html=html.replace('<p id="stamp"></p>','<p id="stamp"></p><button id="brief">Hear Holly</button><button id="look">Look / Trace</button>')
    content=dict(icon=icon,js=js,html=html,stage_image=asset("stage.png"))
    return '# Holly Field app v1\n'+'\n'.join(read(f+'.py') for f in ('collect','posture','stage'))+'\n'+read('launcher.py').replace('__CONTENTS__',repr(content))
def package(script):
    return """#!/bin/sh
set -eu
umask 077
if [ "$(id -u)" = 0 ]; then echo 'Use your normal Linux account, without sudo.'; exit 1; fi
f=$(mktemp)
trap 'rm -f "$f"' EXIT
cat > "$f" <<'HOLLY_FIELD_APP'
"""+script.rstrip()+"""
HOLLY_FIELD_APP
/usr/bin/python3 -I -B "$f" --install
"""
if __name__=='__main__':
    app=build()
    compile(app,'Holly Field','exec')
    out=ROOT/'dist/Holly-Field.run'
    out.parent.mkdir(exist_ok=True)
    out.write_bytes(package(app).encode())
    print("Built",out.name,out.stat().st_size,"bytes")
