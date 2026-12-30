"""Curated port sets and a service-name map for the fallback scanner."""
from __future__ import annotations

# A focused top list — the ports that actually matter in a field sweep.
TOP_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 67, 69, 79, 80, 81, 88, 110, 111, 123, 135, 137, 139,
    143, 161, 389, 427, 443, 445, 464, 465, 500, 512, 513, 514, 515, 543, 548,
    554, 587, 591, 593, 623, 631, 636, 873, 902, 989, 990, 993, 995, 1025, 1080,
    1099, 1194, 1433, 1521, 1723, 1883, 1900, 2049, 2082, 2083, 2222, 2375, 2376,
    2379, 3000, 3128, 3268, 3306, 3389, 3690, 4444, 4567, 4786, 4840, 5000, 5001,
    5009, 5060, 5222, 5353, 5357, 5432, 5555, 5601, 5672, 5900, 5901, 5984, 6000,
    6379, 6443, 6667, 7001, 7070, 7474, 7547, 8000, 8008, 8009, 8080, 8081, 8083,
    8086, 8088, 8089, 8140, 8161, 8443, 8500, 8686, 8888, 9000, 9001, 9042, 9090,
    9092, 9100, 9200, 9418, 9443, 9999, 10000, 10250, 11211, 15672, 16992, 27017,
    27018, 28017, 50000, 50070, 61616,
)

# A fast first pass.
QUICK_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 1521,
    3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 27017,
)

# Fallback service naming when nmap/-sV is unavailable.
SERVICE_NAMES: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 67: "dhcp",
    69: "tftp", 79: "finger", 80: "http", 81: "http-alt", 88: "kerberos",
    110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap", 427: "svrloc",
    443: "https", 445: "microsoft-ds", 464: "kpasswd", 465: "smtps", 500: "isakmp",
    512: "exec", 513: "login", 514: "shell", 515: "printer", 543: "klogin",
    548: "afp", 554: "rtsp", 587: "submission", 591: "http-alt", 593: "ncacn-http",
    623: "ipmi/rmcp", 631: "ipp", 636: "ldaps", 873: "rsync", 902: "vmware-auth",
    989: "ftps-data", 990: "ftps", 993: "imaps", 995: "pop3s", 1080: "socks",
    1099: "java-rmi", 1194: "openvpn", 1433: "ms-sql-s", 1521: "oracle",
    1723: "pptp", 1883: "mqtt", 1900: "upnp", 2049: "nfs", 2082: "cpanel",
    2083: "cpanel-ssl", 2222: "ssh-alt", 2375: "docker", 2376: "docker-tls",
    2379: "etcd", 3000: "http-dev", 3128: "squid-proxy", 3268: "globalcat",
    3306: "mysql", 3389: "ms-wbt-server", 3690: "svn", 4444: "metasploit?",
    4567: "galera", 4786: "cisco-smi", 4840: "opcua", 5000: "upnp/http",
    5001: "http-alt", 5009: "airport-admin", 5060: "sip", 5222: "xmpp",
    5353: "mdns", 5357: "wsdapi", 5432: "postgresql", 5555: "adb/http",
    5601: "kibana", 5672: "amqp", 5900: "vnc", 5901: "vnc-1", 5984: "couchdb",
    6000: "x11", 6379: "redis", 6443: "kube-apiserver", 6667: "irc",
    7001: "weblogic", 7070: "realserver", 7474: "neo4j", 7547: "cwmp/tr069",
    8000: "http-alt", 8008: "http", 8009: "ajp13", 8080: "http-proxy",
    8081: "http-alt", 8083: "http-alt", 8086: "influxdb", 8088: "http-alt",
    8089: "splunkd", 8140: "puppet", 8161: "activemq", 8443: "https-alt",
    8500: "consul", 8686: "jmx", 8888: "http-alt", 9000: "http-alt",
    9001: "tor/http", 9042: "cassandra", 9090: "http-alt/prometheus",
    9092: "kafka", 9100: "jetdirect", 9200: "elasticsearch", 9418: "git",
    9443: "https-alt", 9999: "http-alt", 10000: "webmin", 10250: "kubelet",
    11211: "memcached", 15672: "rabbitmq-mgmt", 16992: "intel-amt",
    27017: "mongodb", 27018: "mongodb", 28017: "mongodb-http", 50000: "sap",
    50070: "hadoop-namenode", 61616: "activemq",
}


def service_name(port: int) -> str:
    return SERVICE_NAMES.get(port, "")


def parse_port_spec(spec: str | None) -> list[int]:
    """Parse ``'22,80,443,8000-8100'`` into a sorted, de-duplicated port list.

    ``None``/empty → the curated top list. ``'-'`` or ``'all'`` → 1-65535.
    ``'quick'`` → the quick set. ``'top'`` → the top set.
    """
    if not spec:
        return list(TOP_PORTS)
    spec = spec.strip().lower()
    if spec in ("top", "default"):
        return list(TOP_PORTS)
    if spec == "quick":
        return list(QUICK_PORTS)
    if spec in ("-", "all", "1-65535"):
        return list(range(1, 65536))
    out: set[int] = set()
    for chunk in spec.replace(" ", "").split(","):
        if not chunk:
            continue
        if "-" in chunk:
            lo_s, hi_s = chunk.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if not (0 < lo <= hi <= 65535):
                raise ValueError(f"Bad port range {chunk!r}")
            out.update(range(lo, hi + 1))
        else:
            p = int(chunk)
            if not 0 < p <= 65535:
                raise ValueError(f"Bad port {p}")
            out.add(p)
    return sorted(out)
