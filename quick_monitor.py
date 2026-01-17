# quick_monitor.py
import time
from advanced_network_scanner import AdvancedNetworkScanner

print("Starting continuous monitoring...")
print("Scanning every 5 minutes. Press Ctrl+C to stop.\n")

while True:
    scanner = AdvancedNetworkScanner()
    scanner.run_scan(scan_ports=False)
    print("\n⏰ Next scan in 5 minutes...\n")
    time.sleep(300)  # 5 minutes