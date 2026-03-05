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
import sys
import os

# Enable ANSI colors on Windows
if platform.system() == "Windows":
    # Set encoding to UTF-8 to handle emojis/Unicode
    try:
        if sys.stdout.encoding.lower() != 'utf-8':
            sys.stdout.reconfigure(encoding='utf-8')
    except:
        pass
    
    # Enable ANSI escape sequences on Windows 10+
    os.system('')
    # Alternative method using ctypes
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
    except:
        pass

class Colors:
    """ANSI color codes for terminal output."""
    RESET = '\033[0m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    
    # Regular colors
    BLACK = '\033[30m'
    RED = '\033[31m'
    GREEN = '\033[32m'
    YELLOW = '\033[33m'
    BLUE = '\033[34m'
    MAGENTA = '\033[35m'
    CYAN = '\033[36m'
    WHITE = '\033[37m'
    
    # Bright colors
    BRIGHT_BLACK = '\033[90m'
    BRIGHT_RED = '\033[91m'
    BRIGHT_GREEN = '\033[92m'
    BRIGHT_YELLOW = '\033[93m'
    BRIGHT_BLUE = '\033[94m'
    BRIGHT_MAGENTA = '\033[95m'
    BRIGHT_CYAN = '\033[96m'
    BRIGHT_WHITE = '\033[97m'
    
    # Background colors
    BG_RED = '\033[41m'
    BG_GREEN = '\033[42m'
    BG_YELLOW = '\033[43m'
    BG_BLUE = '\033[44m'
    BG_MAGENTA = '\033[45m'
    BG_CYAN = '\033[46m'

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
        # self.common_ports = {
        #     21: 'FTP',
        #     22: 'SSH',
        #     23: 'Telnet',
        #     25: 'SMTP',
        #     53: 'DNS',
        #     80: 'HTTP',
        #     110: 'POP3',
        #     143: 'IMAP',
        #     443: 'HTTPS',
        #     445: 'SMB',
        #     554: 'RTSP (IP Camera)',
        #     1935: 'RTMP',
        #     3306: 'MySQL',
        #     3389: 'RDP',
        #     37777: 'Dahua Control',
        #     37778: 'Dahua Video',
        #     5432: 'PostgreSQL',
        #     5900: 'VNC',
        #     8000: 'Hikvision Control',
        #     8008: 'HTTP-Alt',
        #     8080: 'HTTP-Alt',
        #     8081: 'HTTP-Alt',
        #     8443: 'HTTPS-Alt',
        #     8899: 'ONVIF'
        # }


                # Extended port mapping
        self.common_ports = {
            21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
            69: 'TFTP', 80: 'HTTP', 110: 'POP3', 135: 'RPC', 139: 'NetBIOS',
            143: 'IMAP', 389: 'LDAP', 443: 'HTTPS', 445: 'SMB', 554: 'RTSP',
            1935: 'RTMP', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL',
            5900: 'VNC', 6379: 'Redis', 8000: 'HTTP-Alt', 8008: 'HTTP-Alt',
            8080: 'HTTP-Alt', 8443: 'HTTPS-Alt', 8899: 'ONVIF', 9200: 'Elasticsearch',
            27017: 'MongoDB', 37777: 'Dahua-Ctrl', 37778: 'Dahua-Video'
        }

    def load_history(self):
        """Load previous scan history."""
        try:
            if Path(self.history_file).exists():
                with open(self.history_file, 'r') as f:
                    history = json.load(f)
                    return history.get('devices', [])
        except Exception as e:
            print(f"{Colors.YELLOW}⚠️  Could not load history: {e}{Colors.RESET}")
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
            print(f"{Colors.YELLOW}⚠️  Could not save history: {e}{Colors.RESET}")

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
            print(f"{Colors.RED}⚠️  Error getting local IP: {e}{Colors.RESET}")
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
            print(f"{Colors.RED}⚠️  Error getting gateway: {e}{Colors.RESET}")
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
            'F0D5BF': 'Google', '54BF64': 'Huawei', '00408C': 'Axis',
            'BCAD28': 'Hikvision', 'A0BD1D': 'Hikvision', '001212': 'Dahua',
            'B0EBE1': 'Reolink', '00E04C': 'Amcrest'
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
            'Huawei': '📱', 'Microsoft': '💻', 'Hikvision': '📷',
            'Dahua': '📷', 'Axis': '📷', 'Amcrest': '📷', 'Reolink': '📷'
        }
        
        for keyword, emoji in emoji_map.items():
            if keyword.lower() in vendor.lower():
                return f"{vendor} {emoji}"
        return vendor

    def detect_device_type(self, open_ports, hostname, vendor):
        """Detect device type based on open ports and other info."""
        port_nums = [p['port'] for p in open_ports]
        
        # IP Camera Detection
        camera_keywords = ['hikvision', 'dahua', 'axis', 'amcrest', 'reolink', 'camera', 'ipc', 'ezviz', 'foscam', 'uniview']
        if 554 in port_nums or 8000 in port_nums or 37777 in port_nums or 8899 in port_nums or \
           any(x in vendor.lower() for x in camera_keywords) or \
           any(x in hostname.lower() for x in camera_keywords):
            return '📷 CCTV / IP Camera'

        # Router/Gateway detection
        if 80 in port_nums and 443 in port_nums and any(x in vendor.lower() for x in ['tp-link', 'cisco', 'netgear', 'asus', 'd-link']):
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
        if any(x in hostname.lower() for x in ['smart', 'alexa', 'echo', 'nest', 'ring', 'tuya', 'sonos']):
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
        
        print(f"{Colors.DIM}  Scanning {ip_str}...{Colors.RESET}", end='\r')
        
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
            
            # Request full port scan if likely a camera to get all services
            force_port_scan = False
            camera_keywords = ['hikvision', 'dahua', 'axis', 'amcrest', 'reolink', 'camera', 'ipc']
            if any(x in vendor.lower() for x in camera_keywords) or any(x in hostname.lower() for x in camera_keywords):
                force_port_scan = True

            # Port scanning (optional, slower)
            if scan_ports or force_port_scan:
                print(f"{Colors.DIM}  Scanning ports on {ip_str}...{Colors.RESET}", end='\r')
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
            print(f"{Colors.RED}❌ Could not determine local IP address{Colors.RESET}")
            return
        
        gateway = self.get_gateway()
        subnet = self.calculate_subnet(local_ip)
        
        if not subnet:
            print(f"{Colors.RED}❌ Could not calculate subnet{Colors.RESET}")
            return
        
        print(f"\n{Colors.CYAN}{Colors.BOLD}📡 Network Information:{Colors.RESET}")
        print(f"  {Colors.BRIGHT_BLUE}Local IP:{Colors.RESET} {Colors.BRIGHT_WHITE}{local_ip}{Colors.RESET}")
        print(f"  {Colors.BRIGHT_BLUE}Gateway:{Colors.RESET} {Colors.BRIGHT_WHITE}{gateway}{Colors.RESET}")
        print(f"  {Colors.BRIGHT_BLUE}Subnet:{Colors.RESET} {Colors.BRIGHT_WHITE}{subnet}{Colors.RESET}")
        
        if scan_ports:
            print(f"\n{Colors.YELLOW}⚠️  Port scanning enabled - this will take longer{Colors.RESET}")
        
        print(f"\n{Colors.MAGENTA}{Colors.BOLD}🔍 Scanning network {subnet}...{Colors.RESET}")
        print(f"  {Colors.DIM}Please wait...{Colors.RESET}\n")
        
        hosts = list(subnet.hosts())
        start_time = time.time()
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_ip = {executor.submit(self.scan_single_host, ip, scan_ports): ip for ip in hosts}
            
            for future in as_completed(future_to_ip):
                result = future.result()
                if result:
                    self.devices.append(result)
                    ports_info = f" - {Colors.YELLOW}{len(result['open_ports'])} ports{Colors.RESET}" if result['open_ports'] else ""
                    device_flag = ""
                    if '📷' in result['device_type']:
                        device_flag = f" {Colors.BG_RED}{Colors.WHITE} [CCTV] {Colors.RESET}"
                    
                    print(f"  {Colors.GREEN}✓{Colors.RESET} Found: {Colors.BRIGHT_CYAN}{result['ip']:15}{Colors.RESET} - {Colors.BRIGHT_WHITE}{result['hostname']:25}{Colors.RESET} ({Colors.BRIGHT_YELLOW}{result['vendor']}{Colors.RESET}){ports_info}{device_flag}")
        
        scan_time = time.time() - start_time
        
        self.network_info['total_devices'] = len(self.devices)
        self.network_info['online_devices'] = len(self.devices)
        self.network_info['scan_duration'] = f"{scan_time:.2f} seconds"
        
        self.devices.sort(key=lambda x: tuple(map(int, x['ip'].split('.'))))
        
        # Compare with history
        self.compare_with_history(self.devices)
        
        print(f"\n{Colors.GREEN}{Colors.BOLD}✅ Scan complete!{Colors.RESET} Found {Colors.BRIGHT_GREEN}{len(self.devices)}{Colors.RESET} device(s) in {Colors.BRIGHT_CYAN}{scan_time:.2f}{Colors.RESET} seconds")
        
        # Show alerts
        self.show_alerts()
        
        # Save history
        self.save_history()

    def show_alerts(self):
        """Show alerts for new or removed devices."""
        if self.new_devices:
            print(f"\n{Colors.BG_GREEN}{Colors.BLACK}{Colors.BOLD} 🆕 NEW DEVICES DETECTED ({len(self.new_devices)}) {Colors.RESET}")
            for device in self.new_devices:
                print(f"  {Colors.BRIGHT_GREEN}⚠️{Colors.RESET}  {Colors.BRIGHT_CYAN}{device['ip']:15}{Colors.RESET} - {Colors.BRIGHT_WHITE}{device['hostname']:25}{Colors.RESET} - {Colors.BRIGHT_YELLOW}{device['vendor']}{Colors.RESET}")
                print(f"     {Colors.DIM}MAC: {device['mac_address']}{Colors.RESET}")
        
        if self.removed_devices:
            print(f"\n{Colors.BG_YELLOW}{Colors.BLACK}{Colors.BOLD} 📤 DEVICES NO LONGER ONLINE ({len(self.removed_devices)}) {Colors.RESET}")
            for device in self.removed_devices:
                print(f"  {Colors.YELLOW}ℹ️{Colors.RESET}  {Colors.BRIGHT_CYAN}{device['ip']:15}{Colors.RESET} - {Colors.BRIGHT_WHITE}{device['hostname']:25}{Colors.RESET} - {Colors.BRIGHT_YELLOW}{device['vendor']}{Colors.RESET}")

    def generate_report(self):
        """Generate detailed report."""
        report = f"""
{Colors.CYAN}{'='*90}{Colors.RESET}
{Colors.BOLD}{Colors.BRIGHT_CYAN}ADVANCED NETWORK SCAN REPORT{Colors.RESET}
{Colors.CYAN}{'='*90}{Colors.RESET}
{Colors.BRIGHT_BLUE}Scan Time:{Colors.RESET} {self.network_info['scan_time']}
{Colors.BRIGHT_BLUE}Your IP:{Colors.RESET} {Colors.BRIGHT_WHITE}{self.network_info['local_ip']}{Colors.RESET}
{Colors.BRIGHT_BLUE}Gateway:{Colors.RESET} {Colors.BRIGHT_WHITE}{self.network_info['gateway']}{Colors.RESET}
{Colors.BRIGHT_BLUE}Subnet:{Colors.RESET} {Colors.BRIGHT_WHITE}{self.network_info['subnet']}{Colors.RESET}
{Colors.BRIGHT_BLUE}Duration:{Colors.RESET} {Colors.BRIGHT_CYAN}{self.network_info.get('scan_duration', 'N/A')}{Colors.RESET}

{Colors.BRIGHT_GREEN}Devices Online:{Colors.RESET} {self.network_info['online_devices']}
{Colors.BRIGHT_GREEN}New Devices:{Colors.RESET} {self.network_info['new_devices_count']}
{Colors.BRIGHT_YELLOW}Removed Devices:{Colors.RESET} {self.network_info['removed_devices_count']}

{Colors.CYAN}{'='*90}{Colors.RESET}
{Colors.BOLD}{Colors.BRIGHT_MAGENTA}DISCOVERED DEVICES{Colors.RESET}
{Colors.CYAN}{'='*90}{Colors.RESET}

"""
        
        for device in self.devices:
            is_new = device in self.new_devices
            new_marker = f" {Colors.BG_GREEN}{Colors.BLACK}[NEW]{Colors.RESET} 🆕" if is_new else ""
            
            report += f"\n{Colors.BRIGHT_YELLOW}{device['device_type']}{Colors.RESET}{new_marker}\n"
            report += f"{Colors.DIM}{'─'*90}{Colors.RESET}\n"
            report += f"{Colors.BRIGHT_BLUE}IP Address:{Colors.RESET}  {Colors.BRIGHT_CYAN}{device['ip']}{Colors.RESET}\n"
            report += f"{Colors.BRIGHT_BLUE}MAC Address:{Colors.RESET} {Colors.BRIGHT_WHITE}{device['mac_address']}{Colors.RESET}\n"
            report += f"{Colors.BRIGHT_BLUE}Hostname:{Colors.RESET}    {Colors.BRIGHT_WHITE}{device['hostname']}{Colors.RESET}\n"
            report += f"{Colors.BRIGHT_BLUE}Vendor:{Colors.RESET}      {Colors.BRIGHT_YELLOW}{device['vendor']}{Colors.RESET}\n"
            report += f"{Colors.BRIGHT_BLUE}Last Seen:{Colors.RESET}   {Colors.DIM}{device['last_seen']}{Colors.RESET}\n"
            
            # Special section for CCTV
            if '📷' in device['device_type']:
                report += f"\n{Colors.BG_RED}{Colors.BLACK}{Colors.BOLD} 📺 CCTV ACCESS INFO {Colors.RESET}\n"
                open_ports = [p['port'] for p in device['open_ports']]
                
                if 554 in open_ports:
                    report += f"  {Colors.BRIGHT_GREEN}▶ RTSP Stream detected!{Colors.RESET}\n"
                    report += f"    {Colors.WHITE}View with VLC:{Colors.RESET} {Colors.BRIGHT_CYAN}rtsp://{device['ip']}:554/live{Colors.RESET}\n"
                    report += f"    {Colors.DIM}(Stream path may vary: /h264, /ch0, /onvif1){Colors.RESET}\n"
                
                web_ports = [p for p in open_ports if p in [80, 443, 8008, 8080, 8081]]
                if web_ports:
                    report += f"  {Colors.BRIGHT_YELLOW}🔗 Web Interface detected!{Colors.RESET}\n"
                    for p in web_ports:
                        protocol = "https" if p == 443 else "http"
                        report += f"    {Colors.WHITE}Access via browser:{Colors.RESET} {Colors.BRIGHT_CYAN}{protocol}://{device['ip']}:{p}{Colors.RESET}\n"
                
                report += f"\n  {Colors.YELLOW}🔑 Suggested Default Credentials:{Colors.RESET}\n"
                report += f"    • admin / admin\n"
                report += f"    • admin / 12345\n"
                report += f"    • admin / <blank>\n"
            
            if device['open_ports']:
                report += f"\n{Colors.MAGENTA}Open Ports:{Colors.RESET}\n"
                for port_info in device['open_ports']:
                    report += f"  {Colors.GREEN}•{Colors.RESET} Port {Colors.BRIGHT_CYAN}{port_info['port']:5}{Colors.RESET} - {Colors.BRIGHT_WHITE}{port_info['service']}{Colors.RESET}\n"
            
            report += "\n"
        
        if self.removed_devices:
            report += f"\n{Colors.CYAN}{'='*90}{Colors.RESET}\n"
            report += f"{Colors.YELLOW}{Colors.BOLD}DEVICES NO LONGER ONLINE{Colors.RESET}\n"
            report += f"{Colors.CYAN}{'='*90}{Colors.RESET}\n\n"
            
            for device in self.removed_devices:
                report += f"{Colors.BRIGHT_CYAN}{device['ip']:15}{Colors.RESET} - {Colors.BRIGHT_WHITE}{device['hostname']:30}{Colors.RESET} - {Colors.BRIGHT_YELLOW}{device['vendor']}{Colors.RESET}\n"
        
        report += f"\n{Colors.CYAN}{'='*90}{Colors.RESET}\n"
        
        return report

    def save_report(self, base_filename='network_scan'):
        """Save reports."""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        txt_filename = f"{base_filename}_{timestamp}.txt"
        with open(txt_filename, 'w', encoding='utf-8') as f:
            # Strip color codes for text file
            import re
            plain_report = re.sub(r'\033\[[0-9;]+m', '', self.generate_report())
            f.write(plain_report)
        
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
                # Strip emojis for CSV
                device_type_clean = re.sub(r'[^\x00-\x7F]+', '', device['device_type'])
                vendor_clean = re.sub(r'[^\x00-\x7F]+', '', device['vendor'])
                f.write(f"{device['ip']},{device['mac_address']},{device['hostname']},")
                f.write(f"{vendor_clean},{device_type_clean},{device['status']},{ports},{device['last_seen']}\n")
        
        return txt_filename, json_filename, csv_filename

    def run_scan(self, scan_ports=False):
        """Execute the scan."""
        print(f"{Colors.CYAN}{'='*90}{Colors.RESET}")
        print(f"{Colors.BOLD}{Colors.BRIGHT_CYAN}ADVANCED NETWORK SCANNER WITH CCTV DETECTION{Colors.RESET}")
        print(f"{Colors.CYAN}{'='*90}{Colors.RESET}")
        
        self.scan_network(scan_ports=scan_ports)
        print(self.generate_report())
        
        print(f"\n{Colors.MAGENTA}💾 Saving reports...{Colors.RESET}")
        txt, json_f, csv = self.save_report()
        print(f"  {Colors.GREEN}✓{Colors.RESET} {Colors.BRIGHT_WHITE}{txt}{Colors.RESET}")
        print(f"  {Colors.GREEN}✓{Colors.RESET} {Colors.BRIGHT_WHITE}{json_f}{Colors.RESET}")
        print(f"  {Colors.GREEN}✓{Colors.RESET} {Colors.BRIGHT_WHITE}{csv}{Colors.RESET}")

if __name__ == "__main__":
    print(f"\n{Colors.CYAN}{'='*90}{Colors.RESET}")
    print(f"{Colors.BOLD}{Colors.BRIGHT_CYAN}ADVANCED NETWORK SCANNER WITH MONITORING & CCTV{Colors.RESET}")
    print(f"{Colors.CYAN}{'='*90}{Colors.RESET}")
    print(f"\n{Colors.BRIGHT_MAGENTA}Features:{Colors.RESET}")
    print(f"  {Colors.GREEN}✓{Colors.RESET} Device discovery with MAC addresses, hostnames, vendors")
    print(f"  {Colors.GREEN}✓{Colors.RESET} Historical tracking - detects new and removed devices")
    print(f"  {Colors.GREEN}✓{Colors.RESET} CCTV/IP Camera identification (Port 554, 8000, 37777, etc.)")
    print(f"  {Colors.GREEN}✓{Colors.RESET} RTSP Stream & Web UI detection for cameras")
    print(f"  {Colors.GREEN}✓{Colors.RESET} Online MAC vendor lookup")
    print(f"  {Colors.GREEN}✓{Colors.RESET} Multiple export formats (TXT, JSON, CSV)")
    print(f"\n{Colors.YELLOW}⚠️  Only scan networks you own!{Colors.RESET}")
    print(f"{Colors.CYAN}{'='*90}{Colors.RESET}\n")
    
    scan_ports_input = input(f"{Colors.BRIGHT_BLUE}Enable port scanning?{Colors.RESET} (slower but more detailed) (yes/no): ").strip().lower()
    scan_ports = scan_ports_input in ['yes', 'y']
    
    confirm = input(f"{Colors.BRIGHT_BLUE}Start network scan?{Colors.RESET} (yes/no): ").strip().lower()
    
    if confirm in ['yes', 'y']:
        print(f"\n{Colors.BRIGHT_GREEN}🚀 Starting advanced scan...{Colors.RESET}\n")
        scanner = AdvancedNetworkScanner()
        scanner.run_scan(scan_ports=scan_ports)
        print(f"\n{Colors.GREEN}{Colors.BOLD}✅ Scan complete!{Colors.RESET}")
    else:
        print(f"{Colors.YELLOW}Scan cancelled.{Colors.RESET}")
