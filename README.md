# Python Stealth Recon Engine

An asynchronous, custom TCP SYN scanner engineered to study Datacom physics, kernel-level socket management, and IPS evasion. 

## ⚙️ Architecture Features
* **Zero-IPC Multi-Processing:** Separates Artillery (senders) and Overwatch (sniffers) to maximize throughput against the Python GIL.
* **Ghost TCP Signatures:** Manipulates `MSS`, `WScale`, and `Timestamps` to bypass basic stateful firewall filters.
* **Adaptive Latency Tuning:** Calculates physical network RTT via ICMP to dynamically scale Sniffer timeouts.
* **Layer-7 Verification:** Executes full 3-way handshakes to detect `TCPwrapped` application blocks.

## 🚀 Usage
*Requires root (sudo) for raw packet crafting.*
```bash
sudo python3 async_engine.py -t <TARGET_IP> -p 1-1024 -o report.json
