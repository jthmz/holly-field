"""Linux local configuration evidence and short-window device counters only."""
import concurrent.futures,os,time,shutil,subprocess
from pathlib import Path
if __package__:
    from .collect import collect,obs,unknown,run,read

def automatic():
    s=run("timedatectl","show","--property=NTP","--value")
    if s not in ("yes","no"):return unknown("auto","timedatectl")
    return obs("auto","timedatectl","Network time enabled." if s=="yes" else "System time service not enabled. Check alternative sources.","observed" if s=="yes" else "review")
def audit():
    s=run("systemctl","show","auditd.service","-p","ActiveState","--value")
    if s=='active':return obs('audit','systemctl','The audit service reports active. Capture policy unverified.')
    return obs('audit','systemctl','No active auditd service confirmed. Other audit mechanisms may apply.','unknown')
def quota():
    d=shutil.disk_usage('/var/log')
    pct=100*d.free/d.total
    return obs("space","disk usage",f"Log volume has {pct:.1f}% available. Retention requirements unverified.","review" if pct<10 else "observed")
def module():
    aa=(read('/sys/module/apparmor/parameters/enabled') or '').strip()
    se=(read('/sys/fs/selinux/enforce') or '').strip()
    if se=='1':return obs('mac','securityfs','SELinux reports enforcing. Policy coverage unverified.')
    if aa=='Y':return obs('mac','sysfs','AppArmor enabled. Enforcement across applications unverified.')
    return obs('mac','sysfs','Could not confirm AppArmor or SELinux enforcement. Other controls may apply.','unknown')
def lock():
    if 'MATE' not in os.getenv('XDG_CURRENT_DESKTOP','').upper():return unknown("lock","desktop")
    try:
        s=subprocess.run(['/usr/bin/gsettings','get','org.mate.screensaver','lock-enabled'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=3,text=True,check=True).stdout.strip()
    except (OSError,subprocess.SubprocessError):return unknown("lock","MATE")
    if s not in ("true","false"):return unknown("lock","MATE")
    return obs('lock','MATE','Screen saver lock enabled. Idle interval unverified.' if s=='true' else 'Screen saver lock is off in this profile. Other session locks unverified.','observed' if s=='true' else 'review')
def update():
    state=run("systemctl","show","apt-daily-upgrade.timer","-p","ActiveState","--value")
    if state=='active':return obs('patch','systemctl','APT upgrade timer active. Actual update success and patch coverage unverified.')
    return obs("patch","systemctl","No active APT upgrade timer confirmed. Update process unassessed.","unknown")
def forwarding():
    s=(read('/proc/sys/net/ipv4/ip_forward') or '').strip()
    if s not in ('0','1'):return unknown("forward","procfs")
    return obs("forward","procfs","IPv4 forwarding enabled. Confirm an approved router or container role." if s=='1' else "IPv4 forwarding disabled. No assessment of other devices.","review" if s=='1' else "observed")
def journal():
    p=Path('/var/log/journal')
    if p.is_dir():return obs("journal","journal","Persistent journal directory present. Contents and retention not inspected.")
    return obs("journal","journal","Persistent systemd journal directory unconfirmed. Other log stores may apply.","unknown")
def counters():
    raw=read('/proc/net/dev')
    if not raw:return {}
    out={}
    for line in raw.splitlines():
        key,sep,s=line.strip().partition(':')
        if not sep or key=='lo':continue
        v=s.split()
        if len(v)!=16 or not all(r.isdecimal() for r in v):continue
        out[key]=tuple(int(v[k]) for k in (0,8,1,9,2,10,3,11))
    return out
def sample_link(emit,seconds=10):
    keys=['traffic','packets','rxerr','txerr','drops']
    source='kernel counters'
    def missing():
        return [obs(k,source,'Missing counters, interface changes or a reset prevented a stable observation.','unknown') for k in keys]
    start=counters()
    if not start:return missing()
    begin=last=time.monotonic();prev=start;peak=0;count=0
    for n in range(seconds):
        time.sleep(max(0,begin+n+1-time.monotonic()))
        end=counters()
        now=time.monotonic()
        if end.keys()!=start.keys() or any(b<a for k in prev for a,b in zip(prev[k],end[k])):return missing()
        rates=[sum(end[k][i]-prev[k][i] for k in prev)/max(.001,now-last)/1000 for i in [0,1]]
        peak=max(peak,sum(rates));count+=1
        emit(obs('sample',source,f"{count:02d}/{seconds}   {rates[0]:.1f} kB/s in   {rates[1]:.1f} kB/s out"))
        prev=end;last=now
    delta=[sum(end[k][i]-start[k][i] for k in start) for i in range(8)]
    a,b,c,d,e,f,g,h=delta
    return [obs("traffic",source,f"{now-begin:.1f} s across {len(start)} interfaces. {a/1000:.1f} kB in, {b/1000:.1f} kB out. Peak combined {peak:.1f} kB/s."),
            obs("packets",source,f"{c} received, {d} transmitted across non-loopback interfaces. Tunnels can count traffic twice."),
            obs("rxerr",source,f"{e} receive errors recorded during the sample.","review" if e else "observed"),
            obs("txerr",source,f"{f} transmit errors recorded during the sample.","review" if f else "observed"),
            obs("drops",source,f"{g} inbound and {h} outbound drops. Counters alone cannot identify cause.","review" if g+h else "observed")]
def gather(emit):
    t=time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        link=pool.submit(sample_link,emit)
        report=collect(emit)
        for k,fn in [('auto',automatic),('audit',audit),('space',quota),('mac',module),('lock',lock),('patch',update),('forward',forwarding),('journal',journal)]:
            try:r=fn()
            except Exception:r=unknown(k,'local tool')
            emit(r);report['rows'].append(r)
        for r in link.result():report['rows'].append(r);emit(r)
    report['elapsed']=round((time.monotonic()-t)*1000)
    import datetime as dt
    report['finished']=dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')
    return report
