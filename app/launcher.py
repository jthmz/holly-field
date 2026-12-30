import base64, tempfile
CONTENT=__CONTENTS__
def appdir():
    return Path.home()/'.local/share/holly-field'
def put(p,data,mode=0o600,own=None):
    p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    if p.is_symlink():raise ValueError("Refusing a symbolic link")
    if p.exists() and (not own or own not in p.read_bytes()):raise ValueError("Another file uses "+str(p))
    with tempfile.NamedTemporaryFile(dir=p.parent,delete=False) as f:
        os.fchmod(f.fileno(),mode);f.write(data)
    os.replace(f.name,p)
def desktop():
    base=appdir()
    if base.is_symlink():raise ValueError("Unexpected installation folder")
    base.mkdir(parents=True,exist_ok=True,mode=0o700)
    if base.stat().st_uid!=os.getuid():raise ValueError("Check folder ownership")
    os.chmod(base,0o700)
    path=str(base)
    if not re.fullmatch(r"[/a-zA-Z0-9_. -]+",path):raise ValueError("Use a simple home path")
    put(base/'run.py',Path(__file__).read_bytes(),own=b'# Holly Field app v1')
    put(base/'mark.svg',base64.b64decode(CONTENT['icon']),own=b'<!-- Holly Field -->')
    shortcut=('[Desktop Entry]\nType=Application\nName=Holly Field\nComment=Create an offline endpoint review\nExec=/usr/bin/python3 -I -B "'+path+'/run.py" --run\nIcon='+path+'/mark.svg\nTerminal=false\nCategories=Utility;\nX-Holly-Field=true\n').encode()
    dest=None
    if shutil.which('xdg-user-dir',path=PATH):
        dest=subprocess.run(['xdg-user-dir','DESKTOP'],stdout=subprocess.PIPE,text=True,timeout=4).stdout.strip()
    directory=Path(dest) if dest else Path.home()/'Desktop'
    menu=Path.home()/'.local/share/applications/holly-field.desktop'
    put(menu,shortcut,0o700,b'X-Holly-Field=true')
    if directory!=Path.home() and directory.resolve().is_relative_to(Path.home().resolve()):
        icon=directory/'Holly Field.desktop'
        put(icon,shortcut,0o700,b'X-Holly-Field=true')
        if shutil.which('gio',path=PATH):
            subprocess.run(['gio','set',str(icon),'metadata::trusted','true'],timeout=5,check=False)
def render(obj):
    js=CONTENT['js'].replace('__RUN__',json.dumps(obj,ensure_ascii=True,separators=(',',':')).replace('<','\\u003c'))
    h=base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()
    return CONTENT['html'].replace('__HASH__',h).replace('__JS__',js)
def main():
    if sys.platform!='linux' or os.geteuid()==0:raise SystemExit("Use your regular Linux account.")
    os.umask(0o077)
    if sys.argv[1:]==['--install']:desktop()
    elif sys.argv[1:]!=['--run']:raise SystemExit("Open Holly Field from Applications.")
    obj=live_stage(gather)
    out=appdir()/'reports'/('Holly-'+obj['started'][:10]+'-'+obj['run']+'.html')
    put(out,render(obj).encode())
    print('Holly saved the private report to',out,flush=True)
    subprocess.Popen(['/usr/bin/xdg-open',str(out)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
if __name__=='__main__':
    try:main()
    except Exception as e:
        if shutil.which('zenity',path=PATH):
            subprocess.run(['zenity','--error','--no-markup','--text=Holly could not save or open the report. '+str(e)[:140]])
        raise
