import ipaddress
import json
import os
import sqlite3
import threading
import time
from collections import deque
from typing import Any, Dict, List, Optional

from .intel import identify_mac_vendor

DB_PATH = os.environ.get("YNETMON_DB", os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "ynetmon.db"))
_write_lock = threading.Lock()
_device_buffer_lock = threading.Lock()
_device_buffer: Dict[str, Dict[str, Any]] = {}
_last_device_flush: float = time.time()
_packet_buffer_lock = threading.Lock()
_packet_buffer: deque = deque(maxlen=5000)
_last_packet_flush: float = time.time()
_last_pkt_seq: int = 0
_api_key_last_used_cache: Dict[int, float] = {}
_TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")


def is_lan_ip(ip_str: str) -> bool:
    """Validate whether an IP belongs to a local LAN subnet, private RFC 1918 range, or Tailscale mesh."""
    if not ip_str or not isinstance(ip_str, str):
        return False
    ip_clean = ip_str.strip()
    if ip_clean in ("255.255.255.255", "0.0.0.0", "::") or ip_clean.endswith(".255"):
        return False
    try:
        ip = ipaddress.ip_address(ip_clean)
        if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_reserved or ip.is_link_local:
            return False
        if ip.is_private or ip in _TAILSCALE_NET:
            return True
        return False
    except Exception:
        return False



def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA temp_store=MEMORY;")
    return conn


def init_db() -> None:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with _write_lock:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL;")
        cur.execute("PRAGMA auto_vacuum=INCREMENTAL;")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at REAL NOT NULL
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                csrf_token TEXT NOT NULL,
                client_ip TEXT,
                user_agent TEXT,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS api_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                key_hash TEXT UNIQUE NOT NULL,
                prefix TEXT NOT NULL,
                name TEXT NOT NULL,
                role TEXT DEFAULT 'integration',
                created_at REAL NOT NULL,
                last_used_at REAL
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS packets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                iface TEXT,
                src_mac TEXT,
                dst_mac TEXT,
                eth_type TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                ip_version INTEGER,
                ttl INTEGER,
                protocol TEXT,
                l7_proto TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                tcp_flags TEXT,
                seq_num INTEGER,
                ack_num INTEGER,
                window_size INTEGER,
                length INTEGER,
                domain_sni TEXT,
                info TEXT,
                payload_hex TEXT,
                payload_ascii TEXT,
                osi_json TEXT,
                container_name TEXT,
                process_name TEXT
            )
        """)
        cur.execute("CREATE INDEX IF NOT EXISTS idx_packets_ts ON packets(timestamp DESC)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_packets_src_ip ON packets(src_ip)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_packets_dst_ip ON packets(dst_ip)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_packets_proto ON packets(protocol)")

        cur.execute("""
            CREATE TABLE IF NOT EXISTS device_stats (
                ip TEXT PRIMARY KEY,
                mac TEXT,
                hostname TEXT,
                container_name TEXT,
                bytes_sent INTEGER DEFAULT 0,
                bytes_recv INTEGER DEFAULT 0,
                packets_sent INTEGER DEFAULT 0,
                packets_recv INTEGER DEFAULT 0,
                protocols TEXT DEFAULT '',
                first_seen REAL,
                last_seen REAL
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                severity TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                src_ip TEXT,
                dst_ip TEXT,
                dst_port INTEGER,
                message TEXT NOT NULL,
                notified INTEGER DEFAULT 0
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)

        defaults = {
            "webhook_url": "",
            "telegram_bot_token": "",
            "telegram_chat_id": "",
            "signal_mode": "callmebot",
            "signal_phone": "",
            "signal_target": "",
            "signal_api_url": "",
            "hub_url": "",
            "hub_api_key": "",
            "allowlist_ips": "155.133.250.4",
            "watched_ports": "21,22,23,3389,4444,5900",
            "bandwidth_threshold_mbps": "50.0",
            "port_scan_threshold": "15",
            "enable_notifications": "true",
            "max_stored_packets": "5000",
            "retention_hours": "24",
            "flow_dedup_seconds": "5",
            "disk_persistence_enabled": "false",
        }
        for k, v in defaults.items():
            cur.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v))
        cur.execute("UPDATE settings SET value = '5000' WHERE key = 'max_stored_packets' AND value = '2000'")
        cur.execute("UPDATE settings SET value = '5' WHERE key = 'flow_dedup_seconds' AND value = '30'")

        # Remove historic false-positive alerts caused by Steam (155.133.x.x) or own outbound IP
        cur.execute("DELETE FROM alerts WHERE src_ip LIKE '155.133.%' OR src_ip LIKE '162.254.%'")

        # Purge non-LAN/WAN IPs, broadcast, multicast, and link-local fe80 records from device_stats
        cur.execute("""
            DELETE FROM device_stats
            WHERE ip NOT LIKE '192.168.%'
              AND ip NOT LIKE '10.%'
              AND ip NOT LIKE '172.16.%'
              AND ip NOT LIKE '172.17.%'
              AND ip NOT LIKE '172.18.%'
              AND ip NOT LIKE '172.19.%'
              AND ip NOT LIKE '172.20.%'
              AND ip NOT LIKE '172.21.%'
              AND ip NOT LIKE '172.22.%'
              AND ip NOT LIKE '172.23.%'
              AND ip NOT LIKE '172.24.%'
              AND ip NOT LIKE '172.25.%'
              AND ip NOT LIKE '172.26.%'
              AND ip NOT LIKE '172.27.%'
              AND ip NOT LIKE '172.28.%'
              AND ip NOT LIKE '172.29.%'
              AND ip NOT LIKE '172.30.%'
              AND ip NOT LIKE '172.31.%'
              AND ip NOT LIKE '100.%'
        """)
        cur.execute("DELETE FROM device_stats WHERE ip LIKE 'fe80:%' OR ip LIKE '%.255' OR ip IN ('255.255.255.255', '0.0.0.0', '::')")
        cur.execute("UPDATE device_stats SET container_name = '' WHERE (ip LIKE '192.168.%' OR ip LIKE '100.%') AND container_name = 'adguard-home'")

        # Clean expired sessions on startup
        cur.execute("DELETE FROM sessions WHERE expires_at < ?", (time.time(),))

        # Initialize packet sequence from highest recorded DB ID
        cur.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM packets")
        row_id = cur.fetchone()
        global _last_pkt_seq
        if row_id:
            _last_pkt_seq = int(row_id["max_id"])

        conn.commit()
        conn.close()

    try:
        os.chmod(DB_PATH, 0o600)
    except Exception:
        pass


# User & Session DB operations
def get_user_count() -> int:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) AS cnt FROM users")
    row = cur.fetchone()
    conn.close()
    return int(row["cnt"]) if row else 0


def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE username = ?", (username,))
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None


def create_user_db(username: str, password_hash: str, salt: str) -> None:
    with _write_lock:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO users (username, password_hash, salt, created_at) VALUES (?, ?, ?, ?)",
            (username, password_hash, salt, time.time()),
        )
        conn.commit()
        conn.close()


def update_user_password_db(username: str, password_hash: str, salt: str) -> None:
    with _write_lock:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute(
            "UPDATE users SET password_hash = ?, salt = ? WHERE username = ?",
            (password_hash, salt, username),
        )
        conn.commit()
        conn.close()


def create_session_db(
    token_hash: str,
    username: str,
    csrf_token: str,
    client_ip: str,
    user_agent: str,
    expires_at: float,
) -> None:
    with _write_lock:
        conn = get_conn()
        cur = conn.cursor()
        now = time.time()
        cur.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
        cur.execute(
            """
            INSERT OR REPLACE INTO sessions (
                token_hash, username, csrf_token, client_ip, user_agent, created_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (token_hash, username, csrf_token, client_ip, user_agent, now, expires_at),
        )
        conn.commit()
        conn.close()


def get_session_db(token_hash: str) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM sessions WHERE token_hash = ?", (token_hash,))
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None


def delete_session_db(token_hash: str) -> None:
    with _write_lock:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
        conn.commit()
        conn.close()


def delete_user_sessions_db(username: str) -> None:
    with _write_lock:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("DELETE FROM sessions WHERE username = ?", (username,))
        conn.commit()
        conn.close()


def create_api_key_db(key_hash: str, prefix: str, name: str, role: str = "integration") -> Dict[str, Any]:
    now = time.time()
    with _write_lock:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO api_keys (key_hash, prefix, name, role, created_at, last_used_at)
            VALUES (?, ?, ?, ?, ?, NULL)
            """,
            (key_hash, prefix, name, role, now),
        )
        key_id = cur.lastrowid
        conn.commit()
        conn.close()
    return {
        "id": key_id,
        "prefix": prefix,
        "name": name,
        "role": role,
        "created_at": now,
        "last_used_at": None,
    }


def list_api_keys_db() -> List[Dict[str, Any]]:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT id, prefix, name, role, created_at, last_used_at
        FROM api_keys
        ORDER BY id DESC
        """
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_api_key_by_hash(key_hash: str) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT id, key_hash, prefix, name, role, created_at, last_used_at
        FROM api_keys
        WHERE key_hash = ?
        """,
        (key_hash,),
    )
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None


def update_api_key_last_used(key_id: int) -> None:
    now = time.time()
    last_flushed = _api_key_last_used_cache.get(key_id, 0.0)
    if now - last_flushed < 1800.0:
        return
    _api_key_last_used_cache[key_id] = now
    with _write_lock:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (now, key_id))
        conn.commit()
        conn.close()


def delete_api_key_db(key_id: int) -> bool:
    with _write_lock:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("DELETE FROM api_keys WHERE id = ?", (key_id,))
        deleted = cur.rowcount > 0
        conn.commit()
        conn.close()
    return deleted


def buffer_device_traffic(
    ip: str,
    mac: str,
    container: str,
    b_sent: int,
    b_recv: int,
    p_sent: int,
    p_recv: int,
    proto: str,
    now: float,
) -> None:
    if not is_lan_ip(ip):
        return
    with _device_buffer_lock:
        dev = _device_buffer.get(ip)
        if not dev:
            _device_buffer[ip] = {
                "mac": mac,
                "container": container,
                "b_sent": b_sent,
                "b_recv": b_recv,
                "p_sent": p_sent,
                "p_recv": p_recv,
                "protos": {proto} if proto else set(),
                "last_seen": now,
            }
        else:
            if mac and (not dev["mac"] or dev["mac"] == "L3/TUNNEL"):
                dev["mac"] = mac
            if container:
                dev["container"] = container
            dev["b_sent"] += b_sent
            dev["b_recv"] += b_recv
            dev["p_sent"] += p_sent
            dev["p_recv"] += p_recv
            if proto:
                dev["protos"].add(proto)
            dev["last_seen"] = now


def flush_device_buffer() -> None:
    global _last_device_flush
    with _device_buffer_lock:
        if not _device_buffer:
            return
        to_flush = list(_device_buffer.items())
        _device_buffer.clear()
        _last_device_flush = time.time()

    with _write_lock:
        conn = get_conn()
        cur = conn.cursor()
        for ip, dev in to_flush:
            proto_str = ",".join(sorted(dev["protos"]))
            _upsert_device(
                cur,
                ip,
                dev["mac"],
                dev["container"],
                dev["b_sent"],
                dev["b_recv"],
                dev["p_sent"],
                dev["p_recv"],
                proto_str,
                dev["last_seen"],
            )
        conn.commit()
        conn.close()


def flush_packet_buffer() -> None:
    settings = get_settings()
    if settings.get("disk_persistence_enabled", "false").lower() not in ("true", "1", "yes"):
        return

    global _last_packet_flush, _last_pkt_seq
    with _packet_buffer_lock:
        if not _packet_buffer:
            return
        batch = list(_packet_buffer)
        _last_packet_flush = time.time()

    with _write_lock:
        conn = get_conn()
        cur = conn.cursor()
        cur.executemany(
            """
            INSERT OR REPLACE INTO packets (
                id, timestamp, iface, src_mac, dst_mac, eth_type,
                src_ip, dst_ip, ip_version, ttl, protocol, l7_proto,
                src_port, dst_port, tcp_flags, seq_num, ack_num, window_size,
                length, domain_sni, info, payload_hex, payload_ascii, osi_json,
                container_name, process_name
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    p.get("id"),
                    p.get("timestamp", time.time()),
                    p.get("iface", "any"),
                    p.get("src_mac", ""),
                    p.get("dst_mac", ""),
                    p.get("eth_type", "IPv4"),
                    p.get("src_ip", ""),
                    p.get("dst_ip", ""),
                    p.get("ip_version", 4),
                    p.get("ttl", 64),
                    p.get("protocol", "TCP"),
                    p.get("l7_proto", ""),
                    p.get("src_port", 0),
                    p.get("dst_port", 0),
                    p.get("tcp_flags", ""),
                    p.get("seq_num", 0),
                    p.get("ack_num", 0),
                    p.get("window_size", 0),
                    p.get("length", 0),
                    p.get("domain_sni", ""),
                    p.get("info", ""),
                    p.get("payload_hex", ""),
                    p.get("payload_ascii", ""),
                    json.dumps(p.get("osi", {}), ensure_ascii=False) if isinstance(p.get("osi"), (dict, list)) else str(p.get("osi") or "{}"),
                    p.get("container_name", ""),
                    p.get("process_name", ""),
                )
                for p in batch
            ],
        )

        max_pkts = int(settings.get("max_stored_packets", "5000") or 5000)
        max_pkts = max(100, min(50000, max_pkts))
        cur.execute(
            "DELETE FROM packets WHERE id <= (SELECT MAX(id) - ? FROM packets)",
            (max_pkts,),
        )
        conn.commit()
        conn.close()


def insert_packet(pkt: Dict[str, Any]) -> int:
    global _last_pkt_seq
    with _packet_buffer_lock:
        _last_pkt_seq += 1
        pkt_id = _last_pkt_seq
        pkt["id"] = pkt_id
        _packet_buffer.append(pkt)
        should_flush = len(_packet_buffer) >= 5000

    settings = get_settings()
    if should_flush and settings.get("disk_persistence_enabled", "false").lower() in ("true", "1", "yes"):
        flush_packet_buffer()

    record_device_traffic_only(pkt)
    return pkt_id


def record_device_traffic_only(pkt: Dict[str, Any]) -> None:
    """Update device bandwidth/packet counters in memory without SQL query."""
    now = pkt.get("timestamp", time.time())
    length = int(pkt.get("length", 0))
    proto = pkt.get("l7_proto") or pkt.get("protocol") or "OTHER"
    src_ip = pkt.get("src_ip", "")
    dst_ip = pkt.get("dst_ip", "")
    src_container = pkt.get("src_container", "")
    dst_container = pkt.get("dst_container", "")

    if src_ip and is_lan_ip(src_ip):
        buffer_device_traffic(src_ip, pkt.get("src_mac", ""), src_container, length, 0, 1, 0, proto, now)
    if dst_ip and is_lan_ip(dst_ip):
        buffer_device_traffic(dst_ip, pkt.get("dst_mac", ""), dst_container, 0, length, 0, 1, proto, now)
    if now - _last_device_flush > 600.0 or len(_device_buffer) > 200:
        flush_device_buffer()


def _upsert_device(
    cur: sqlite3.Cursor,
    ip: str,
    mac: str,
    container: str,
    b_sent: int,
    b_recv: int,
    p_sent: int,
    p_recv: int,
    proto: str,
    now: float,
) -> None:
    if not is_lan_ip(ip):
        return
    cur.execute("SELECT protocols, container_name, mac, hostname FROM device_stats WHERE ip = ?", (ip,))
    row = cur.fetchone()
    if row is None:
        cur.execute(
            """
            INSERT INTO device_stats (
                ip, mac, hostname, container_name,
                bytes_sent, bytes_recv, packets_sent, packets_recv,
                protocols, first_seen, last_seen
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ip, mac, "", container, b_sent, b_recv, p_sent, p_recv, proto, now, now),
        )
    else:
        existing_protos = set(filter(None, (row["protocols"] or "").split(",")))
        if proto:
            existing_protos.add(proto)
        new_protos = ",".join(sorted(existing_protos))
        new_container = container if container else (row["container_name"] or "")
        new_mac = mac if (mac and mac != "L3/TUNNEL") else (row["mac"] or mac)
        cur.execute(
            """
            UPDATE device_stats
            SET mac = ?,
                container_name = ?,
                bytes_sent = bytes_sent + ?,
                bytes_recv = bytes_recv + ?,
                packets_sent = packets_sent + ?,
                packets_recv = packets_recv + ?,
                protocols = ?,
                last_seen = ?
            WHERE ip = ?
            """,
            (new_mac, new_container, b_sent, b_recv, p_sent, p_recv, new_protos, now, ip),
        )


def _packet_matches(
    p: Dict[str, Any],
    ip: Optional[str] = None,
    port: Optional[int] = None,
    protocol: Optional[str] = None,
    search: Optional[str] = None,
    container: Optional[str] = None,
) -> bool:
    if ip:
        ip_l = ip.lower()
        if ip_l not in (p.get("src_ip") or "").lower() and ip_l not in (p.get("dst_ip") or "").lower():
            return False
    if port:
        if p.get("src_port") != port and p.get("dst_port") != port:
            return False
    if protocol:
        proto_u = protocol.upper()
        if (p.get("protocol") or "").upper() != proto_u and (p.get("l7_proto") or "").upper() != proto_u:
            return False
    if container:
        if container.lower() not in (p.get("container_name") or "").lower():
            return False
    if search:
        s_l = search.lower()
        matched = (
            s_l in (p.get("info") or "").lower()
            or s_l in (p.get("domain_sni") or "").lower()
            or s_l in (p.get("payload_ascii") or "").lower()
            or s_l in (p.get("process_name") or "").lower()
        )
        if not matched:
            return False
    return True


def query_packets(
    limit: int = 50,
    offset: int = 0,
    ip: Optional[str] = None,
    port: Optional[int] = None,
    protocol: Optional[str] = None,
    search: Optional[str] = None,
    container: Optional[str] = None,
) -> Dict[str, Any]:
    safe_limit = min(200, max(1, limit))
    safe_offset = max(0, offset)

    # 1. Match from RAM packet buffer (newest first)
    with _packet_buffer_lock:
        mem_packets = [
            p for p in reversed(_packet_buffer)
            if _packet_matches(p, ip, port, protocol, search, container)
        ]
    mem_count = len(mem_packets)

    # 2. Count & query from database
    conn = get_conn()
    cur = conn.cursor()
    clauses = []
    params: List[Any] = []
    if ip:
        clauses.append("(src_ip LIKE ? OR dst_ip LIKE ?)")
        params.extend([f"%{ip[:64]}%", f"%{ip[:64]}%"])
    if port:
        clauses.append("(src_port = ? OR dst_port = ?)")
        params.extend([port, port])
    if protocol:
        clauses.append("(UPPER(protocol) = UPPER(?) OR UPPER(l7_proto) = UPPER(?))")
        params.extend([protocol[:16], protocol[:16]])
    if container:
        clauses.append("container_name LIKE ?")
        params.append(f"%{container[:64]}%")
    if search:
        clauses.append("(info LIKE ? OR domain_sni LIKE ? OR payload_ascii LIKE ? OR process_name LIKE ?)")
        s_val = f"%{search[:100]}%"
        params.extend([s_val, s_val, s_val, s_val])

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    cur.execute(f"SELECT COUNT(*) AS cnt FROM packets {where_sql}", params)
    cnt_row = cur.fetchone()
    db_count = int(cnt_row["cnt"]) if cnt_row else 0
    total_count = mem_count + db_count

    # 3. Assemble slice from memory and DB
    result_packets: List[Dict[str, Any]] = []
    if safe_offset < mem_count:
        result_packets.extend(mem_packets[safe_offset : safe_offset + safe_limit])

    needed_from_db = safe_limit - len(result_packets)
    if needed_from_db > 0 and db_count > 0:
        db_offset = max(0, safe_offset - mem_count)
        sql = f"SELECT * FROM packets {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
        cur.execute(sql, [*params, needed_from_db, db_offset])
        for r in cur.fetchall():
            row_dict = dict(r)
            try:
                row_dict["osi"] = json.loads(row_dict.get("osi_json") or "{}")
            except Exception:
                row_dict["osi"] = {}
            result_packets.append(row_dict)

    conn.close()
    return {"packets": result_packets, "total": total_count, "limit": safe_limit, "offset": safe_offset}


def get_packet_by_id(pkt_id: int) -> Optional[Dict[str, Any]]:
    with _packet_buffer_lock:
        for p in reversed(_packet_buffer):
            if p.get("id") == pkt_id:
                res = dict(p)
                if isinstance(res.get("osi"), str):
                    try:
                        res["osi"] = json.loads(res["osi"])
                    except Exception:
                        pass
                return res

    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM packets WHERE id = ?", (pkt_id,))
    row = cur.fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    try:
        d["osi"] = json.loads(d.get("osi_json") or "{}")
    except Exception:
        d["osi"] = {}
    return d


def get_device_stats(
    limit: int = 100,
    search: Optional[str] = None,
    filter_type: Optional[str] = None,
) -> List[Dict[str, Any]]:
    now = time.time()
    with _device_buffer_lock:
        buffered_copy = {ip: dict(dev, protos=set(dev["protos"])) for ip, dev in _device_buffer.items()}
    conn = get_conn()
    cur = conn.cursor()

    sql = """
        SELECT *, (bytes_sent + bytes_recv) AS total_bytes
        FROM device_stats
        WHERE 1=1
    """
    params: List[Any] = []

    if search:
        s_val = f"%{search[:64]}%"
        sql += " AND (ip LIKE ? OR hostname LIKE ? OR container_name LIKE ? OR protocols LIKE ?)"
        params.extend([s_val, s_val, s_val, s_val])

    if filter_type == "docker":
        sql += " AND container_name != ''"
    elif filter_type == "lan":
        sql += " AND (ip LIKE '192.168.%' OR ip LIKE '10.%') AND container_name = ''"

    sql += " ORDER BY last_seen DESC LIMIT ?"
    params.append(min(500, max(1, limit)))

    cur.execute(sql, tuple(params))
    raw_rows = cur.fetchall()
    conn.close()

    merged: Dict[str, Dict[str, Any]] = {}
    for r in raw_rows:
        d = dict(r)
        ip = d.get("ip") or ""
        if ip in buffered_copy:
            buf = buffered_copy.pop(ip)
            d["bytes_sent"] = int(d.get("bytes_sent") or 0) + buf["b_sent"]
            d["bytes_recv"] = int(d.get("bytes_recv") or 0) + buf["b_recv"]
            d["packets_sent"] = int(d.get("packets_sent") or 0) + buf["p_sent"]
            d["packets_recv"] = int(d.get("packets_recv") or 0) + buf["p_recv"]
            d["total_bytes"] = d["bytes_sent"] + d["bytes_recv"]
            d["last_seen"] = max(float(d.get("last_seen") or 0.0), float(buf["last_seen"]))
            if buf["mac"] and buf["mac"] != "L3/TUNNEL":
                d["mac"] = buf["mac"]
            if buf["container"]:
                d["container_name"] = buf["container"]
            existing_protos = set(filter(None, (d.get("protocols") or "").split(",")))
            d["protocols"] = ",".join(sorted(existing_protos | buf["protos"]))
        merged[ip] = d

    for ip, buf in buffered_copy.items():
        protos_str = ",".join(sorted(buf["protos"]))
        if search:
            sl = search.lower()
            if not (sl in ip.lower() or sl in (buf["container"] or "").lower() or sl in protos_str.lower()):
                continue
        if filter_type == "docker" and not buf["container"]:
            continue
        if filter_type == "lan" and not ((ip.startswith("192.168.") or ip.startswith("10.")) and not buf["container"]):
            continue
        merged[ip] = {
            "ip": ip,
            "mac": buf["mac"],
            "hostname": "",
            "container_name": buf["container"],
            "bytes_sent": buf["b_sent"],
            "bytes_recv": buf["b_recv"],
            "packets_sent": buf["p_sent"],
            "packets_recv": buf["p_recv"],
            "total_bytes": buf["b_sent"] + buf["b_recv"],
            "protocols": protos_str,
            "first_seen": buf["last_seen"],
            "last_seen": buf["last_seen"],
        }

    out = []
    for d in sorted(merged.values(), key=lambda x: float(x.get("last_seen") or 0.0), reverse=True):
        last_s = float(d.get("last_seen") or 0.0)
        is_online = (now - last_s) < 900.0
        if filter_type == "active" and not is_online:
            continue
        mac = d.get("mac") or ""
        container = d.get("container_name") or ""
        ip = d.get("ip") or ""

        # Vendor or Device Type Identification
        vendor = identify_mac_vendor(mac)
        if container:
            device_type = "Docker Container"
        elif ip.startswith("100."):
            device_type = "Tailscale / VPN"
        elif ip == "192.168.1.1":
            device_type = "Ağ Ağ Geçidi (Router)"
        elif ip == "192.168.1.150":
            device_type = "Debian Ana Sunucu"
        else:
            device_type = "LAN Cihazı"

        d["is_online"] = is_online
        d["status_text"] = "Aktif" if is_online else "Çevrimdışı"
        d["vendor"] = vendor
        d["device_type"] = device_type
        out.append(d)
        if len(out) >= min(500, max(1, limit)):
            break

    return out


def update_device_name_db(ip: str, custom_name: str) -> bool:
    with _write_lock:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("UPDATE device_stats SET hostname = ? WHERE ip = ?", (custom_name.strip()[:64], ip))
        changed = cur.rowcount > 0
        conn.commit()
        conn.close()
        return changed


def delete_device_db(ip: str) -> bool:
    with _write_lock:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("DELETE FROM device_stats WHERE ip = ?", (ip,))
        changed = cur.rowcount > 0
        conn.commit()
        conn.close()
        return changed


def insert_alert(
    severity: str,
    rule_name: str,
    src_ip: str,
    dst_ip: str,
    dst_port: int,
    message: str,
    notified: bool = False,
) -> int:
    with _write_lock:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO alerts (timestamp, severity, rule_name, src_ip, dst_ip, dst_port, message, notified)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (time.time(), severity, rule_name, src_ip, dst_ip, dst_port, message, 1 if notified else 0),
        )
        aid = cur.lastrowid or 0
        if aid % 50 == 0:
            cur.execute("DELETE FROM alerts WHERE id NOT IN (SELECT id FROM alerts ORDER BY id DESC LIMIT 500)")
        conn.commit()
        conn.close()
        return aid


def get_alerts(limit: int = 50) -> List[Dict[str, Any]]:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (min(200, max(1, limit)),))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def clear_alerts_db() -> None:
    with _write_lock:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("DELETE FROM alerts")
        conn.commit()
        conn.close()


def clear_packets_db() -> None:
    with _packet_buffer_lock:
        _packet_buffer.clear()
    with _write_lock:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("DELETE FROM packets")
        conn.commit()
        cur.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        conn.close()


def run_db_maintenance() -> Dict[str, Any]:
    """Prune old packets by count & age, cap device_stats, and checkpoint WAL so disk usage stays bounded."""
    settings = get_settings()
    is_disk_enabled = settings.get("disk_persistence_enabled", "false").lower() in ("true", "1", "yes")
    if is_disk_enabled:
        flush_packet_buffer()
    flush_device_buffer()
    with _write_lock:
        conn = get_conn()
        cur = conn.cursor()
        if is_disk_enabled:
            cur.execute("SELECT key, value FROM settings WHERE key IN ('max_stored_packets', 'retention_hours')")
            cfg = {r["key"]: r["value"] for r in cur.fetchall()}
            max_pkts = int(cfg.get("max_stored_packets", "5000") or 5000)
            max_pkts = max(100, min(10000, max_pkts))
            ret_hours = float(cfg.get("retention_hours", "24") or 24.0)
            cutoff = time.time() - (ret_hours * 3600.0)

            cur.execute("DELETE FROM packets WHERE timestamp < ?", (cutoff,))
            cur.execute(
                "DELETE FROM packets WHERE id NOT IN (SELECT id FROM packets ORDER BY id DESC LIMIT ?)",
                (max_pkts,),
            )
        cur.execute(
            "DELETE FROM device_stats WHERE ip NOT IN (SELECT ip FROM device_stats ORDER BY last_seen DESC LIMIT 300)"
        )
        cur.execute("DELETE FROM sessions WHERE expires_at < ?", (time.time(),))
        conn.commit()
        try:
            cur.execute("PRAGMA wal_checkpoint(PASSIVE);")
        except Exception:
            pass
        conn.close()
    return get_storage_stats()


def get_storage_stats() -> Dict[str, Any]:
    now = time.time()
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) AS p_cnt FROM packets")
    p_cnt = int(cur.fetchone()["p_cnt"])
    cur.execute("SELECT COUNT(*) AS active_cnt FROM device_stats WHERE last_seen > ?", (now - 900.0,))
    active_d_cnt = int(cur.fetchone()["active_cnt"] or 0)
    cur.execute("SELECT COUNT(*) AS total_cnt FROM device_stats")
    total_d_cnt = int(cur.fetchone()["total_cnt"] or 0)
    cur.execute("SELECT COUNT(*) AS a_cnt FROM alerts")
    a_cnt = int(cur.fetchone()["a_cnt"])
    conn.close()

    with _packet_buffer_lock:
        ram_pkts = len(_packet_buffer)
    total_pkts = p_cnt + ram_pkts

    total_bytes = 0
    for suffix in ("", "-wal", "-shm"):
        p = DB_PATH + suffix
        if os.path.exists(p):
            try:
                total_bytes += os.path.getsize(p)
            except Exception:
                pass
    settings = get_settings()
    disk_persist = settings.get("disk_persistence_enabled", "false").lower() in ("true", "1", "yes")
    return {
        "db_size_bytes": total_bytes,
        "db_size_mb": round(total_bytes / (1024 * 1024), 2),
        "packets_count": total_pkts,
        "ram_packets_count": ram_pkts,
        "db_packets_count": p_cnt,
        "disk_persistence_enabled": disk_persist,
        "devices_count": active_d_cnt,
        "active_devices_count": active_d_cnt,
        "total_devices_count": total_d_cnt,
        "alerts_count": a_cnt,
    }


_settings_cache: Optional[Dict[str, str]] = None
_settings_lock = threading.Lock()


def get_settings() -> Dict[str, str]:
    global _settings_cache
    if _settings_cache is not None:
        return _settings_cache
    with _settings_lock:
        if _settings_cache is not None:
            return _settings_cache
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("SELECT key, value FROM settings")
        _settings_cache = {r["key"]: r["value"] for r in cur.fetchall()}
        conn.close()
        return _settings_cache


def update_settings(new_settings: Dict[str, Any]) -> Dict[str, str]:
    global _settings_cache
    allowed_keys = {
        "webhook_url",
        "telegram_bot_token",
        "telegram_chat_id",
        "signal_mode",
        "signal_phone",
        "signal_target",
        "signal_api_url",
        "hub_url",
        "hub_api_key",
        "allowlist_ips",
        "watched_ports",
        "bandwidth_threshold_mbps",
        "port_scan_threshold",
        "enable_notifications",
        "max_stored_packets",
        "retention_hours",
        "flow_dedup_seconds",
        "disk_persistence_enabled",
    }
    with _write_lock:
        conn = get_conn()
        cur = conn.cursor()
        for k, v in new_settings.items():
            if k in allowed_keys:
                cur.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (k, str(v)))
        conn.commit()
        conn.close()
    with _settings_lock:
        _settings_cache = None
    return get_settings()
