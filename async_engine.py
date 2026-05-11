import os
import sys
import time
import random
import subprocess
import atexit
import signal
import json
import urllib.request
import argparse
import socket
from multiprocessing import Process, Queue, Event, cpu_count
from scapy.all import IP, TCP, ICMP, sr1, send, sniff, conf, fragment

# Disable Scapy's verbose output
conf.verb = 0
CURRENT_TARGET = None

# --- PHASE 2: PARSING & OSINT ---
def parse_ports(port_string):
    if port_string == "-": return list(range(1, 65536))
    ports = set()
    for part in port_string.split(','):
        if '-' in part:
            start, end = map(int, part.split('-'))
            ports.update(range(start, end + 1))
        else: ports.add(int(part))
    return list(ports)

def get_asn_info(ip):
    if ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172.16.") or ip.startswith("127."):
        return {"org": "Private Network", "asn": "N/A", "country": "Local"}
    try:
        url = f"http://ip-api.com/json/{ip}"
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=5) as response:
            data = json.loads(response.read().decode())
            if data.get("status") == "success":
                return {"org": data.get("isp", "Unknown"), "asn": data.get("as", "Unknown"), "country": data.get("country", "Unknown")}
    except Exception: return {"org": "Lookup Failed", "asn": "Error", "country": "Error"}
    return {"org": "Unknown", "asn": "Unknown", "country": "Unknown"}

# --- PHASE 3: KERNEL STATE MANAGEMENT ---
def apply_rst_suppression(target):
    if not target: return
    check = subprocess.run(["iptables", "-C", "OUTPUT", "-p", "tcp", "--tcp-flags", "RST", "RST", "-d", target, "-j", "DROP"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if check.returncode != 0:
        subprocess.run(["iptables", "-A", "OUTPUT", "-p", "tcp", "--tcp-flags", "RST", "RST", "-d", target, "-j", "DROP"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def remove_rst_suppression(target):
    if not target: return
    subprocess.run(["iptables", "-D", "OUTPUT", "-p", "tcp", "--tcp-flags", "RST", "RST", "-d", target, "-j", "DROP"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def signal_handler(sig, frame):
    remove_rst_suppression(CURRENT_TARGET)
    sys.exit(0)

# --- PHASE 4.9: ADAPTIVE PHYSICS ---
def measure_latency(target):
    print(f"[*] Measuring network latency to {target} (Adaptive Timeout)...")
    start = time.time()
    reply = sr1(IP(dst=target)/ICMP(), timeout=2, verbose=False)
    if reply:
        rtt = time.time() - start
        timeout_val = max(0.5, min(rtt * 4, 3.0)) # 4x RTT buffer
        print(f"    [+] Target ALIVE. RTT: {rtt*1000:.1f}ms -> Sniffer Timeout: {timeout_val:.2f}s")
        return timeout_val
    else:
        print("    [-] Target blocked ICMP Ping. Defaulting timeout to 1.5s.")
        return 1.5

def guess_os(ttl, window):
    if ttl <= 64: return "Linux / Unix / macOS", 64 - ttl
    elif ttl <= 128: return "Windows", 128 - ttl
    elif ttl <= 255: return "Cisco Router / Hardware", 255 - ttl
    else: return "Unknown", "?"

# --- PHASE 5: LAYER-7 VERIFICATION ---
def verify_l7_state(target, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.5)
    try:
        s.connect((target, port))
        time.sleep(0.3) 
        s.settimeout(1.0)
        try:
            data = s.recv(1024)
            return "OPEN (Banner Received)" if data else "TCPwrapped (FIN received)"
        except socket.timeout:
            return "OPEN (Quiet/Established)"
        except ConnectionResetError:
            return "TCPwrapped (RST received)"
    except Exception:
        return "L7 Connection Failed"
    finally:
        s.close()

# --- PHASE 6: INTELLIGENCE EXPORT ---
def export_intelligence(target, target_info, final_open_data, filtered_list, closed_list, filename):
    print(f"\n[*] Compiling machine-readable intelligence report...")
    report = {
        "metadata": {
            "target_ip": target,
            "organization": target_info.get("org", "Unknown"),
            "location": target_info.get("country", "Unknown"),
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
        },
        "statistics": {
            "total_filtered": len(filtered_list),
            "total_closed": len(closed_list),
            "total_open": len(final_open_data)
        },
        "ports": []
    }

    # Pull pre-calculated data so we don't scan Layer-7 twice
    for port, data in final_open_data.items():
        port_data = {
            "port": port,
            "layer_4_state": "OPEN",
            "layer_7_state": data["l7_status"],
            "os_fingerprint": data["os_guess"],
            "network_distance_hops": data["hops"],
            "raw_ttl": data["ttl"]
        }
        report["ports"].append(port_data)

    try:
        with open(filename, 'w') as f:
            json.dump(report, f, indent=4)
        print(f"[+] Intelligence exported successfully to: {filename}")
    except Exception as e:
        print(f"[-] Failed to write export file: {e}")

# --- CORE ENGINE WORKERS ---
def sniffer_worker(target_ip, result_queue, stop_event, bpf_timeout):
    working_iface = conf.route.route(target_ip)[0]
    bpf_filter = f"src host {target_ip} and tcp"
    local_open, local_closed = [], []
    
    def packet_handler(pkt):
        if pkt.haslayer(TCP):
            flags = pkt[TCP].flags
            if flags == 0x12 or flags == "SA":
                local_open.append((pkt[TCP].sport, pkt[IP].ttl, pkt[TCP].window))
            elif flags in [0x14, 0x04, "R", "RA"]:
                local_closed.append(pkt[TCP].sport)

    while not stop_event.is_set():
        sniff(iface=working_iface, filter=bpf_filter, timeout=bpf_timeout, prn=packet_handler)
    result_queue.put({"open": local_open, "closed": local_closed})

def sender_worker(target_ip, ports_chunk, dpi_targets):
    # GHOST TCP OPTIONS (Bypass IPS)
    ghost_options = [('MSS', 1460), ('SAckOK', b''), ('Timestamp', (int(time.time()), 0)), ('NOP', None), ('WScale', 7)]
    
    for i, port in enumerate(ports_chunk):
        ephemeral_port = random.randint(49152, 65535)
        pkt = IP(dst=target_ip)/TCP(sport=ephemeral_port, dport=port, flags="S", window=64240, options=ghost_options)
        
        if port in dpi_targets:
            for f in fragment(pkt, fragsize=512): send(f, verbose=False)
            time.sleep(0.05)
        else:
            send(pkt, verbose=False)
            
        # TUNED PACING: Wait 50ms every 20 packets to prevent VM/Router Buffer Collapse
        if i > 0 and i % 20 == 0:
            time.sleep(0.05)

def main():
    global CURRENT_TARGET
    parser = argparse.ArgumentParser(description="Custom Multi-Core Recon Engine")
    parser.add_argument("-t", "--target", required=True)
    parser.add_argument("-p", "--ports", default="-")
    parser.add_argument("--dpi-ports", default="80,443,22,21,135,445")
    parser.add_argument("--retries", type=int, default=2, help="Number of sweep passes to verify Filtered ports")
    parser.add_argument("-o", "--output", help="Export intelligence to a JSON file (e.g., report.json)")
    args = parser.parse_args()
    
    CURRENT_TARGET = args.target
    all_ports = parse_ports(args.ports)
    dpi_targets = set(parse_ports(args.dpi_ports))
    
    random.shuffle(all_ports)
    atexit.register(remove_rst_suppression, CURRENT_TARGET)
    signal.signal(signal.SIGINT, signal_handler)
    
    print(f"\n[*] Booting Phase 6 Master Engine...")
    apply_rst_suppression(CURRENT_TARGET)
    
    target_info = get_asn_info(CURRENT_TARGET)
    print(f"[*] Target Identity: {CURRENT_TARGET} | {target_info['org']} | {target_info['country']}")
    
    adaptive_timeout = measure_latency(CURRENT_TARGET)
    
    global_open = {}
    global_closed = set()
    ports_to_scan = all_ports
    cores = max(1, cpu_count() - 1)
    
    # --- MULTI-PASS RETRY LOOP ---
    for attempt in range(args.retries):
        if not ports_to_scan: break
            
        print(f"\n[*] --- SWEEP PASS {attempt + 1}/{args.retries} ---")
        print(f"[*] Firing at {len(ports_to_scan)} Target Ports across {cores} CPUs...")
        
        result_queue = Queue()
        stop_event = Event()
        
        sniffer_proc = Process(target=sniffer_worker, args=(CURRENT_TARGET, result_queue, stop_event, adaptive_timeout))
        sniffer_proc.start()
        time.sleep(1) 
        
        chunks = [ports_to_scan[i::cores] for i in range(cores)]
        procs = [Process(target=sender_worker, args=(CURRENT_TARGET, chunk, dpi_targets)) for chunk in chunks]
        
        for p in procs: p.start()
        for p in procs: p.join(timeout=300)
        
        print("[*] Artillery finished. Overwatch gathering late packets...")
        time.sleep(adaptive_timeout + 1)
        stop_event.set()
        sniffer_proc.join(timeout=5)
        
        raw = result_queue.get() if not result_queue.empty() else {"open": [], "closed": []}
        
        for port, ttl, window in raw["open"]:
            global_open[port] = (ttl, window)
        global_closed.update(raw["closed"])
        
        filtered_set = set(ports_to_scan) - set(global_open.keys()) - global_closed
        
        if filtered_set and attempt < args.retries - 1:
            print(f"[!] Warning: {len(filtered_set)} ports returned no state. Re-engaging...")
            ports_to_scan = list(filtered_set)
            random.shuffle(ports_to_scan)
        else:
            ports_to_scan = list(filtered_set) 
    
    # --- TERMINAL REPORTING ---
    print("\n[*] --- Final Reconnaissance Report ---")
    
    filtered_list = sorted(ports_to_scan)
    closed_list = sorted(list(global_closed))

    if len(filtered_list) > 25: print(f"[-] Not shown: {len(filtered_list)} filtered ports (Confirmed Dropped).")
    elif len(filtered_list) > 0: print(f"[-] Filtered Ports: {', '.join(map(str, filtered_list))}")

    if len(closed_list) > 25: print(f"[-] Not shown: {len(closed_list)} closed ports (Confirmed RST).")
    elif len(closed_list) > 0: print(f"[-] Closed Ports: {', '.join(map(str, closed_list))}")
            
    # Dictionary to hold the final state to pass to the JSON exporter
    final_open_data = {}
            
    if not global_open:
        print(f"[-] No open ports found in the scanned range.")
    else:
        for port in sorted(global_open.keys()):
            print(f"\n[*] Verifying Port {port} at Application Layer (Phase 5)...")
            l7_status = verify_l7_state(CURRENT_TARGET, port)
            
            ttl, window = global_open[port]
            os_guess, hops = guess_os(ttl, window)
            
            # Save state for exporter
            final_open_data[port] = {
                "l7_status": l7_status,
                "os_guess": os_guess,
                "hops": hops,
                "ttl": ttl
            }
            
            # The requested TTL patch
            print(f"[+] Port {port}: {l7_status}")
            print(f"    -> OS Base: {os_guess} ({hops} hops away | Raw TTL: {ttl})")

    # --- PHASE 6 TRIGGER ---
    if args.output:
        export_intelligence(CURRENT_TARGET, target_info, final_open_data, filtered_list, closed_list, args.output)

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("[!] Please run as root (sudo).")
        sys.exit(1)
    main()
