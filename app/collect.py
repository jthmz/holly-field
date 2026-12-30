"""Holly Field. Local, unprivileged observations. No targets, packets or credentials."""
import concurrent.futures, datetime, hashlib, ipaddress, json, os, platform, re, secrets, shutil, subprocess, sys, time
from pathlib import Path
VERSION="1.2.0"
PATH="/usr/bin:/bin:/usr/sbin:/sbin"
def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
def run(*args):
    exe=shutil.which(args[0],path=PATH)
    if not exe:return None
    try:
        p=subprocess.run([exe,*args[1:]],timeout=3,env={"LC_ALL":"C","PATH":PATH},stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,encoding="utf8",errors="replace")
        if p.returncode==0 and len(p.stdout)<1000000:return p.stdout.strip()
    except (OSError,subprocess.TimeoutExpired):pass
    return None
def read(name):
    try:return Path(name).read_text(errors="replace")[:65536]
    except OSError:return None
def obs(key,source,note,state="observed"):
    return dict(id=key,source=source,note=note,state=state)
def unknown(key,source):
    return obs(key,source,"No usable reading from this account.","unknown")
def valid_ip(s):
    try:
        a=ipaddress.ip_address(s.strip().split("%")[0])
        return not a.is_unspecified and not a.is_multicast and not a.is_link_local and not a.is_loopback
    except ValueError:return False
def device():
    s=run("nmcli","-t","-f","TYPE,STATE","device","status")
    if s is None:return unknown("link","nmcli")
    kinds=[p.split(":")[0] for p in s.splitlines() if ":connected" in p and p.split(":")[0] in ("ethernet","wifi","gsm","bridge","tun","wireguard","vlan")]
    return obs("link","nmcli",", ".join(sorted(set(kinds)))+" connected." if kinds else "No recognized active link in NetworkManager.","observed" if kinds else "unknown")
def addresses():
    a=json.loads(run("ip","-j","address","show","up") or "null")
    if not isinstance(a,list):return unknown("ip","ip address")
    found=[i for dev in a for i in dev.get("addr_info",[]) if i.get("scope")=="global" and valid_ip(i.get("local",""))]
    return address_result(found,"ip address")
def address_result(found,source):
    v4=sum(i.get("family")=="inet" for i in found)
    return obs("ip",source,str(v4)+" IPv4 and "+str(len(found)-v4)+" IPv6 addresses in use, excluding loopback and link-local.","observed" if found else "review")
def routes():
    rows=[]
    for v in ["-4","-6"]:
        a=json.loads(run("ip","-j",v,"route","show","default") or "null")
        if not isinstance(a,list):return unknown("route","ip route")
        rows.append(sum(r.get("dst")=="default" and "dev" in r and r.get("type","unicast")=="unicast" for r in a))
    return obs("route","ip route",f"Main table has {rows[0]} IPv4 and {rows[1]} IPv6 default routes. Policy routing may differ.","observed" if sum(rows) else "review")
def dns():
    d=read("/etc/resolv.conf")
    if d is None:return unknown("dns","resolv.conf")
    servers=[]
    for server in re.findall(r"(?m)^\s*nameserver\s+(\S+)",d):
        try:
            item=ipaddress.ip_address(server.split("%")[0])
            if not item.is_unspecified and not item.is_multicast:servers.append(item)
        except ValueError:pass
    return obs("dns","resolv.conf",f"{len(servers)} resolver entries including {sum(a.is_loopback for a in servers)} local stubs. No lookups sent.","observed" if servers else "review")
def tcp_summary(ends,source):
    local=0
    for addr in ends:
        addr=addr.strip("[]").split("%")[0]
        if addr=="*":continue
        a=ipaddress.ip_address(addr)
        local+=bool(a.is_loopback or (getattr(a,'ipv4_mapped',None) and a.ipv4_mapped.is_loopback))
    return obs("tcp",source,f"{len(ends)-local} non-loopback or wildcard and {local} loopback TCP listeners. Reachability untested.","review" if len(ends)>local else "observed")
def tcp():
    s=run("ss","-H","-lnt")
    if s is None:return unknown("tcp","ss")
    return tcp_summary([line.split()[3].rsplit(":",1)[0] for line in s.splitlines()],"ss")
def clock():
    s=run("timedatectl","show","--property=NTPSynchronized","--value")
    if s not in ("yes","no"):return unknown("time","timedatectl")
    return obs("time","timedatectl","OS reports clock synchronized." if s=="yes" else "OS does not confirm clock synchronization.","observed" if s=="yes" else "review")
def linux_log():
    states=[run("systemctl","is-active",x) for x in ("systemd-journald.service","rsyslog.service")]
    if "active" in states:return obs("log","systemctl","At least one local logging service is active. Retention and forwarding unverified.")
    return unknown("log","systemctl")
def firewall():
    # Service state alone cannot establish a loaded packet filtering policy.
    yes=sum(run("systemctl","show",n+".service","-p","ActiveState","--value")=="active" for n in ("ufw","firewalld","nftables"))
    if yes:return obs("fw","systemctl",f"{yes} firewall management services active. Effective rules unverified.")
    return obs("fw","systemctl","No active manager confirmed. Static rules may still apply.","unknown")
def mac_link():
    s=run("ifconfig","-a")
    if not s:return unknown("link","ifconfig")
    return obs("link","ifconfig",f"{s.count('status: active')} active interfaces reported.")
def mac_ip():
    s=run("ifconfig","-a")
    if not s:return unknown("ip","ifconfig")
    return address_result([dict(family=k) for k,x in re.findall(r"(?m)^\s+(inet6?)\s+(\S+)",s) if valid_ip(x)],"ifconfig")
def mac_route():
    s=run("netstat","-rn")
    if not s:return unknown("route","netstat")
    n=len(re.findall(r"(?m)^default\s",s))
    return obs("route","netstat",f"{n} default entries across interface scopes. Reachability untested.","review" if n==0 else "observed")
def mac_tcp():
    s=run("netstat","-an","-p","tcp")
    if not s or "Local Address" not in s:return unknown("tcp","netstat")
    return tcp_summary([line.split()[3].rsplit(".",1)[0] for line in s.splitlines() if line.strip().endswith("LISTEN")],"netstat")
def mac_fw():
    s=run("/usr/libexec/ApplicationFirewall/socketfilterfw","--getglobalstate")
    if not s:return unknown("fw","Application Firewall")
    if "enabled" in s:return obs("fw","Application Firewall","macOS application firewall enabled. Rules unverified.")
    if "disabled" in s:return obs("fw","Application Firewall","macOS application firewall reports disabled. Other filters unverified.","review")
    return unknown("fw","Application Firewall")
def mac_time():
    s=run("systemsetup","-getusingnetworktime")
    if not s or not re.search(r"Network Time: (On|Off)",s):return unknown("time","systemsetup")
    return obs("time","systemsetup","Automatic time "+("on" if "Time: On" in s else "off")+". Synchronization unverified.","observed" if "Time: On" in s else "review")
def mac_log():
    s=run("launchctl","print","system/com.apple.logd")
    if s and "state = running" in s:return obs("log","launchctl","Local unified logging service running. Retention unverified.")
    return unknown("log","launchctl")
def mac_dns():
    s=run("scutil","--dns")
    if not s:return unknown("dns","scutil")
    n=len(set(re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)",s)))
    return obs("dns","scutil",f"{n} unique resolver entries. No lookups sent.","observed" if n else "review")
def collect(emit=None):
    osname=platform.system()
    if osname not in ("Darwin","Linux"):raise RuntimeError("Run on a Linux or Mac endpoint")
    names=["link","ip","route","dns","time","tcp","fw","log"]
    funcs=[device,addresses,routes,dns,clock,tcp,firewall,linux_log] if osname=="Linux" else [mac_link,mac_ip,mac_route,mac_dns,mac_time,mac_tcp,mac_fw,mac_log]
    start=utc()
    t=time.monotonic()
    rows=[]
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        jobs={pool.submit(f):k for f,k in zip(funcs,names)}
        for job in concurrent.futures.as_completed(jobs):
            k=jobs[job]
            try:row=job.result()
            except Exception:row=unknown(k,"local tool")
            rows.append(row)
            if emit:emit(row)
    return dict(version=VERSION,run=secrets.token_hex(5).upper(),platform=osname,started=start,finished=utc(),elapsed=round(1000*(time.monotonic()-t)),rows=sorted(rows,key=lambda r:names.index(r['id'])))
