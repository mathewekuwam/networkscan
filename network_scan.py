import socket
import subprocess
import platform
import re
from datetime import datetime
from pathlib import Path
import json
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed
import time
import requests

class AdvancedNetworkScanner:
    def __init__(self):
        self.system = platform.system()
        self.devices = []
        self.history_file = 'network_scan_history.json'
        self.previous_devices = self.load_history()
        self.new_devices = []
        self.removed_devices = []
        
        self.network_info = {
            'scan_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'local_ip': None,
            'gateway': None,
            'subnet': None,
            'total_devices': 0,
            'online_devices': 0,
            'new_devices_count': 0,
            'removed_devices_count': 0
        }
        
        # Common ports to scan
        self.common_ports = {
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            110: 'POP3',
            143: 'IMAP',
            443: 'HTTPS',
            445: 'SMB',
            3306: 'MySQL',
            3389: 'RDP',
            5432: 'PostgreSQL',
            5900: 'VNC',
            8080: 'HTTP-Alt',
            8443: 'HTTPS-Alt'
        }

    def load_history(self):
        """Load previous scan history."""
        try:
            if Path(self.history_file).exists():
                with open(self.history_file, 'r') as f:
                    history = json.load(f)
                    return history.get('devices', [])
        except Exception as e:
            print(f"⚠️  Could not load history: {e}")
        return []

    def save_history(self):
        """Save current scan to history."""
        try:
            history_data = {
                'last_scan': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'devices': self.devices,
                'network_info': self.network_info
            }
            with open(self.history_file, 'w') as f:
                json.dump(history_data, f, indent=2)
        except Exception as e:
            print(f"⚠️  Could not save history: {e}")

    def get_local_ip(self):
        """Get the local IP address."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            self.network_info['local_ip'] = local_ip
            return local_ip
        except Exception as e:
            print(f"⚠️  Error getting local IP: {e}")
            return None

    def get_gateway(self):
        """Get the default gateway."""
        try:
            if self.system == "Windows":
                result = subprocess.check_output("ipconfig", shell=True).decode()
                gateway_match = re.search(r'Default Gateway.*: ([\d.]+)', result)
                gateway = gateway_match.group(1) if gateway_match else None
            else:
                try:
                    result = subprocess.check_output("ip route | grep default", shell=True).decode()
                    gateway_match = re.search(r'default via ([\d.]+)', result)
                    gateway = gateway_match.group(1) if gateway_match else None
                except:
                    result = subprocess.check_output("route -n | grep '^0.0.0.0' | awk '{print $2}'", shell=True).decode()
                    gateway = result.strip()
            
            self.network_info['gateway'] = gateway
            return gateway
        except Exception as e:
            print(f"⚠️  Error getting gateway: {e}")
            return None

    def calculate_subnet(self, ip):
        """Calculate the subnet range."""
        try:
            network = ipaddress.IPv4Network(f"{ip}/24", strict=False)
            self.network_info['subnet'] = str(network)
            return network
        except Exception as e:
            return None

    def ping_host(self, ip):
        """Check if host is online."""
        try:
            param = "-n" if self.system == "Windows" else "-c"
            timeout_param = "-w" if self.system == "Windows" else "-W"
            command = ["ping", param, "1", timeout_param, "1", ip]
            result = subprocess.run(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=2
            )
            return result.returncode == 0
        except:
            return False

    def scan_port(self, ip, port, timeout=0.5):
        """Scan a single port."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            sock.close()
            return result == 0
        except:
            return False

    def scan_device_ports(self, ip):
        """Scan common ports on a device."""
        open_ports = []
        for port, service in self.common_ports.items():
            if self.scan_port(ip, port):
                open_ports.append({'port': port, 'service': service})
        return open_ports

    def get_mac_address(self, ip):
        """Get MAC address for an IP."""
        try:
            if self.system == "Windows":
                output = subprocess.check_output(f"arp -a {ip}", shell=True).decode()
                mac_match = re.search(r'([\da-fA-F]{2}[:-]){5}[\da-fA-F]{2}', output)
                if mac_match:
                    return mac_match.group(0).upper().replace('-', ':')
            else:
                try:
                    output = subprocess.check_output(f"arp -n {ip}", shell=True).decode()
                    mac_match = re.search(r'([\da-fA-F]{2}:){5}[\da-fA-F]{2}', output)
                    if mac_match:
                        return mac_match.group(0).upper()
                except:
                    output = subprocess.check_output(f"ip neigh show {ip}", shell=True).decode()
                    mac_match = re.search(r'([\da-fA-F]{2}:){5}[\da-fA-F]{2}', output)
                    if mac_match:
                        return mac_match.group(0).upper()
        except:
            pass
        return "Unknown"

    def get_hostname(self, ip):
        """Resolve hostname."""
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except:
            return "Unknown"

    def lookup_mac_vendor_online(self, mac):
        """Lookup MAC vendor using online API."""
        if mac == "Unknown":
            return "Unknown Vendor"
        
        try:
            # Use macvendors.com API (free, no key required)
            mac_clean = mac.replace(':', '').replace('-', '')[:6]
            response = requests.get(
                f"https://api.macvendors.com/{mac}",
                timeout=2
            )
            if response.status_code == 200:
                vendor = response.text.strip()
                return self.add_vendor_emoji(vendor)
            else:
                return self.get_vendor_from_mac_local(mac)
        except:
            return self.get_vendor_from_mac_local(mac)

    def get_vendor_from_mac_local(self, mac):
        """Fallback local vendor lookup."""
        if mac == "Unknown":
            return "Unknown Vendor"
        
        mac_prefix = mac[:8].replace(':', '').upper()
        
        vendor_db = {
            '000393': 'Apple', '000502': 'Apple', '0010FA': 'Apple',
            '001B63': 'Apple', '0025BC': 'Apple', '0050F2': 'Microsoft',
            '00155D': 'Microsoft', '7085C2': 'Microsoft', '0006F6': 'Cisco',
            '0007EB': 'Cisco', '1C6A7A': 'Samsung', '7C6193': 'Samsung',
            'B8C75D': 'Samsung', '885D90': 'Xiaomi', '34CE00': 'Xiaomi',
            'F0B429': 'TP-Link', 'A0F3C1': 'TP-Link', 'B0487A': 'Raspberry Pi',
            'DCA632': 'Raspberry Pi', '6C4008': 'Amazon', '44650D': 'Amazon',
            'F0D5BF': 'Google', '54BF64': 'Huawei'
        }
        
        for prefix, vendor in vendor_db.items():
            if mac_prefix.startswith(prefix):
                return self.add_vendor_emoji(vendor)
        
        return "Unknown Vendor"

    def add_vendor_emoji(self, vendor):
        """Add emoji to vendor name."""
        emoji_map = {
            'Apple': '🍎', 'Samsung': '📱', 'Xiaomi': '📱',
            'Intel': '💻', 'Raspberry': '🥧', 'TP-Link': '📡',
            'Cisco': '🔌', 'Amazon': '📦', 'Google': '🔍',
            'Huawei': '📱', 'Microsoft': '💻'
        }
        
        for keyword, emoji in emoji_map.items():
            if keyword.lower() in vendor.lower():
                return f"{vendor} {emoji}"
        return vendor

    def detect_device_type(self, open_ports, hostname, vendor):
        """Detect device type based on open ports and other info."""
        port_nums = [p['port'] for p in open_ports]
        
        # Router/Gateway detection
        if 80 in port_nums and 443 in port_nums and any(x in vendor.lower() for x in ['tp-link', 'cisco', 'netgear', 'asus']):
            return '🌐 Router/Gateway'
        
        # Server detection
        if 22 in port_nums and (80 in port_nums or 443 in port_nums):
            return '🖥️ Web Server'
        
        if 3306 in port_nums or 5432 in port_nums:
            return '🗄️ Database Server'
        
        # Desktop/Laptop
        if 445 in port_nums or 3389 in port_nums:
            return '💻 Windows Computer'
        
        if 22 in port_nums and 'linux' in hostname.lower():
            return '🐧 Linux Computer'
        
        # Mobile/IoT
        if 'iphone' in hostname.lower() or 'ipad' in hostname.lower():
            return '📱 iOS Device'
        
        if 'android' in hostname.lower():
            return '📱 Android Device'
        
        if 'raspberry' in vendor.lower():
            return '🥧 Raspberry Pi'
        
        # Smart Home
        if any(x in hostname.lower() for x in ['smart', 'alexa', 'echo', 'nest', 'ring']):
            return '🏠 Smart Home Device'
        
        return '📱 Network Device'

    def compare_with_history(self, current_devices):
        """Compare current scan with previous scan."""
        if not self.previous_devices:
            return
        
        # Get MAC addresses from previous scan
        previous_macs = {d['mac_address'] for d in self.previous_devices if d.get('mac_address') != 'Unknown'}
        current_macs = {d['mac_address'] for d in current_devices if d.get('mac_address') != 'Unknown'}
        
        # Find new devices
        new_macs = current_macs - previous_macs
        self.new_devices = [d for d in current_devices if d['mac_address'] in new_macs]
        
        # Find removed devices (were online, now offline)
        removed_macs = previous_macs - current_macs
        self.removed_devices = [d for d in self.previous_devices if d['mac_address'] in removed_macs]
        
        self.network_info['new_devices_count'] = len(self.new_devices)
        self.network_info['removed_devices_count'] = len(self.removed_devices)

    def scan_single_host(self, ip, scan_ports=False):
        """Scan a single host."""
        ip_str = str(ip)
        
        if ip_str.endswith('.0') or ip_str.endswith('.255'):
            return None
        
        print(f"  Scanning {ip_str}...", end='\r')
        
        is_online = self.ping_host(ip_str)
        
        if is_online:
            mac = self.get_mac_address(ip_str)
            hostname = self.get_hostname(ip_str)
            
            # Use online vendor lookup (with fallback)
            vendor = self.lookup_mac_vendor_online(mac)
            
            device_info = {
                'ip': ip_str,
                'hostname': hostname,
                'mac_address': mac,
                'vendor': vendor,
                'status': 'Online',
                'last_seen': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'open_ports': []
            }
            
            # Port scanning (optional, slower)
            if scan_ports:
                print(f"  Scanning ports on {ip_str}...", end='\r')
                device_info['open_ports'] = self.scan_device_ports(ip_str)
            
            # Detect device type
            device_info['device_type'] = self.detect_device_type(
                device_info['open_ports'], 
                hostname, 
                vendor
            )
            
            # Special markings
            if ip_str == self.network_info.get('gateway'):
                device_info['device_type'] = '🌐 Gateway/Router'
            elif ip_str == self.network_info.get('local_ip'):
                device_info['device_type'] = '💻 This Computer'
            
            return device_info
        
        return None

    def scan_network(self, scan_ports=False, max_workers=50):
        """Scan the network."""
        local_ip = self.get_local_ip()
        if not local_ip:
            print("❌ Could not determine local IP address")
            return
        
        gateway = self.get_gateway()
        subnet = self.calculate_subnet(local_ip)
        
        if not subnet:
            print("❌ Could not calculate subnet")
            return
        
        print(f"\n📡 Network Information:")
        print(f"  Local IP: {local_ip}")
        print(f"  Gateway: {gateway}")
        print(f"  Subnet: {subnet}")
        
        if scan_ports:
            print(f"\n⚠️  Port scanning enabled - this will take longer")
        
        print(f"\n🔍 Scanning network {subnet}...")
        print(f"  Please wait...\n")
        
        hosts = list(subnet.hosts())
        start_time = time.time()
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_ip = {executor.submit(self.scan_single_host, ip, scan_ports): ip for ip in hosts}
            
            for future in as_completed(future_to_ip):
                result = future.result()
                if result:
                    self.devices.append(result)
                    ports_info = f" - {len(result['open_ports'])} ports" if result['open_ports'] else ""
                    print(f"  ✓ Found: {result['ip']:15} - {result['hostname']:25} ({result['vendor']}){ports_info}")
        
        scan_time = time.time() - start_time
        
        self.network_info['total_devices'] = len(self.devices)
        self.network_info['online_devices'] = len(self.devices)
        self.network_info['scan_duration'] = f"{scan_time:.2f} seconds"
        
        self.devices.sort(key=lambda x: tuple(map(int, x['ip'].split('.'))))
        
        # Compare with history
        self.compare_with_history(self.devices)
        
        print(f"\n✅ Scan complete! Found {len(self.devices)} device(s) in {scan_time:.2f} seconds")
        
        # Show alerts
        self.show_alerts()
        
        # Save history
        self.save_history()

    def show_alerts(self):
        """Show alerts for new or removed devices."""
        if self.new_devices:
            print(f"\n🆕 NEW DEVICES DETECTED ({len(self.new_devices)}):")
            for device in self.new_devices:
                print(f"  ⚠️  {device['ip']:15} - {device['hostname']:25} - {device['vendor']}")
                print(f"     MAC: {device['mac_address']}")
        
        if self.removed_devices:
            print(f"\n📤 DEVICES NO LONGER ONLINE ({len(self.removed_devices)}):")
            for device in self.removed_devices:
                print(f"  ℹ️  {device['ip']:15} - {device['hostname']:25} - {device['vendor']}")

    def generate_report(self):
        """Generate detailed report."""
        report = f"""
{'='*90}
ADVANCED NETWORK SCAN REPORT
{'='*90}
Scan Time: {self.network_info['scan_time']}
Your IP: {self.network_info['local_ip']}
Gateway: {self.network_info['gateway']}
Subnet: {self.network_info['subnet']}
Duration: {self.network_info.get('scan_duration', 'N/A')}

Devices Online: {self.network_info['online_devices']}
New Devices: {self.network_info['new_devices_count']}
Removed Devices: {self.network_info['removed_devices_count']}

{'='*90}
DISCOVERED DEVICES
{'='*90}

"""
        
        for device in self.devices:
            is_new = device in self.new_devices
            new_marker = " [NEW] 🆕" if is_new else ""
            
            report += f"\n{device['device_type']}{new_marker}\n"
            report += f"{'─'*90}\n"
            report += f"IP Address:  {device['ip']}\n"
            report += f"MAC Address: {device['mac_address']}\n"
            report += f"Hostname:    {device['hostname']}\n"
            report += f"Vendor:      {device['vendor']}\n"
            report += f"Last Seen:   {device['last_seen']}\n"
            
            if device['open_ports']:
                report += f"\nOpen Ports:\n"
                for port_info in device['open_ports']:
                    report += f"  • Port {port_info['port']:5} - {port_info['service']}\n"
            
            report += "\n"
        
        if self.removed_devices:
            report += f"\n{'='*90}\n"
            report += "DEVICES NO LONGER ONLINE\n"
            report += f"{'='*90}\n\n"
            
            for device in self.removed_devices:
                report += f"{device['ip']:15} - {device['hostname']:30} - {device['vendor']}\n"
        
        report += f"\n{'='*90}\n"
        
        return report

    def save_report(self, base_filename='network_scan'):
        """Save reports."""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        txt_filename = f"{base_filename}_{timestamp}.txt"
        with open(txt_filename, 'w', encoding='utf-8') as f:
            f.write(self.generate_report())
        
        json_filename = f"{base_filename}_{timestamp}.json"
        report_data = {
            'network_info': self.network_info,
            'devices': self.devices,
            'new_devices': self.new_devices,
            'removed_devices': self.removed_devices
        }
        with open(json_filename, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2)
        
        csv_filename = f"{base_filename}_{timestamp}.csv"
        with open(csv_filename, 'w', encoding='utf-8') as f:
            f.write("IP,MAC,Hostname,Vendor,Device Type,Status,Open Ports,Last Seen\n")
            for device in self.devices:
                ports = ';'.join([f"{p['port']}/{p['service']}" for p in device['open_ports']])
                f.write(f"{device['ip']},{device['mac_address']},{device['hostname']},")
                f.write(f"{device['vendor']},{device['device_type']},{device['status']},{ports},{device['last_seen']}\n")
        
        return txt_filename, json_filename, csv_filename

    def run_scan(self, scan_ports=False):
        """Execute the scan."""
        print("="*90)
        print("ADVANCED NETWORK SCANNER")
        print("="*90)
        
        self.scan_network(scan_ports=scan_ports)
        print(self.generate_report())
        
        print("\n💾 Saving reports...")
        txt, json_f, csv = self.save_report()
        print(f"  ✓ {txt}")
        print(f"  ✓ {json_f}")
        print(f"  ✓ {csv}")

if __name__ == "__main__":
    print("\n" + "="*90)
    print("ADVANCED NETWORK SCANNER WITH MONITORING")
    print("="*90)
    print("\nFeatures:")
    print("  ✓ Device discovery with MAC addresses, hostnames, vendors")
    print("  ✓ Historical tracking - detects new and removed devices")
    print("  ✓ Optional port scanning for service detection")
    print("  ✓ Online MAC vendor lookup")
    print("  ✓ Device type detection")
    print("  ✓ Multiple export formats (TXT, JSON, CSV)")
    print("\n⚠️  Only scan networks you own!")
    print("="*90 + "\n")
    
    scan_ports_input = input("Enable port scanning? (slower but more detailed) (yes/no): ").strip().lower()
    scan_ports = scan_ports_input in ['yes', 'y']
    
    confirm = input("Start network scan? (yes/no): ").strip().lower()
    
    if confirm in ['yes', 'y']:
        print("\n🚀 Starting advanced scan...\n")
        scanner = AdvancedNetworkScanner()
        scanner.run_scan(scan_ports=scan_ports)
        print("\n✅ Scan complete!")
    else:
        print("Scan cancelled.")