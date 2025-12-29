"""
SYNTHETIC MALWARE DATASET GENERATOR
Generates all 20 non-functional malware samples for educational research
FOR ACADEMIC USE ONLY - All samples are safe and non-functional
"""

import os

def create_output_directory():
    """Create output directory for synthetic samples"""
    if not os.path.exists('synthetic_samples'):
        os.makedirs('synthetic_samples')
    return 'synthetic_samples'

def generate_sample_01():
    return '''# SYNTHETIC SAMPLE 01 - NON-FUNCTIONAL KEYLOGGER PATTERN
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT ACTUALLY LOG KEYS

from pynput import keyboard
import requests
import json
import threading

captured_data = ""
remote_server = "192.168.99.99"
remote_port = "8888"
upload_interval = 12

def transmit_dummy_data():
    """Simulated data transmission - does not actually send"""
    try:
        data_package = json.dumps({"keystrokeData" : captured_data})
        invalid_endpoint = f"http://NONEXISTENT-{remote_server}:{remote_port}"
        print(f"[SIMULATION] Would POST to: {invalid_endpoint}")
        timer_thread = threading.Timer(upload_interval, transmit_dummy_data)
        # timer_thread.start()  # Disabled
    except Exception as err:
        print(f"[SIMULATION] Error pattern: {err}")

def handle_key_press(key):
    """Simulated key handler - only prints simulation messages"""
    global captured_data
    print(f"[SIMULATION] Key event: {key}")
    
    if key == keyboard.Key.enter:
        captured_data += "\\\\n"
    elif key == keyboard.Key.tab:
        captured_data += "\\\\t"
    elif key == keyboard.Key.space:
        captured_data += " "
    elif key == keyboard.Key.esc:
        return False
    else:
        captured_data += str(key).strip("'")

# Main execution disabled for safety
print("SYNTHETIC KEYLOGGER PATTERN - NOT FUNCTIONAL")
'''

def generate_sample_02():
    return '''# SYNTHETIC SAMPLE 02 - NON-FUNCTIONAL RANSOMWARE PATTERN
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT ENCRYPT FILES

import os
from cryptography.fernet import Fernet

target_files = []

def scan_directory():
    """Simulated file scanning - does not access real filesystem"""
    dummy_files = ["document1.txt", "photo2.jpg", "data3.xlsx"]
    print(f"[SIMULATION] Would scan for files")
    return dummy_files

for dummy_file in scan_directory():
    if dummy_file not in ["encrypt.py", "secretkey.key", "decrypt.py"]:
        if os.path.isfile(dummy_file):
            target_files.append(dummy_file)

print(f"[SIMULATION] Target files: {target_files}")

encryption_key = Fernet.generate_key()
print(f"[SIMULATION] Generated dummy key")

for target in target_files:
    print(f"[SIMULATION] Would encrypt: {target}")

print("[SIMULATION] Your files would be encrypted! Send 50 Bitcoin to recover!")
print("SYNTHETIC RANSOMWARE PATTERN - NOT FUNCTIONAL")
'''

def generate_sample_03():
    return '''# SYNTHETIC SAMPLE 03 - NON-FUNCTIONAL C2 COMMUNICATION
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT CONNECT TO SERVERS

from threading import Thread
from time import sleep
from requests import get
from json import loads, dumps

class DummyCommChannel(Thread):
    """Simulated command and control communication"""
    
    def __init__(self, config_data):
        Thread.__init__(self, name='dummy_communication')
        self.command_server = "http://fake-c2-server-4729.invalid"
        self.beacon_frequency = 8
        self.user_id = "dummy_user_123"
        self.debug_mode = True
    
    def fetch_commands(self):
        """Simulated command retrieval - does not connect"""
        if self.debug_mode:
            print(f'[SIMULATION] Would connect to: {self.command_server}')
        
        try:
            dummy_commands = {"action": "none", "target": "simulation"}
            print(f"[SIMULATION] Received commands: {dummy_commands}")
        except Exception as err:
            print(f'[SIMULATION] Communication error: {err}')

print("SYNTHETIC C2 COMMUNICATION PATTERN - NOT FUNCTIONAL")
'''

def generate_sample_04():
    return '''# SYNTHETIC SAMPLE 04 - NON-FUNCTIONAL INFO STEALER
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT STEAL DATA

import getpass
import sys
from os import path

class DummyConfig:
    """Simulated configuration class - uses fake paths"""
    
    def __init__(self):
        self.user_name = "DUMMY_USER"
        self.executable_name = "Dummy.exe"
        self.install_path = f"C:\\\\FAKE\\\\PATH\\\\{self.user_name}\\\\Startup\\\\"
        self.log_file_name = "dummy_log.txt"
        self.data_path = f"C:\\\\FAKE\\\\DATA\\\\{self.user_name}\\\\AppData\\\\"
        self.debug_enabled = True
        self.keylog_active = False
        self.control_server = "http://fake-malware-c2.invalid"
        self.load_config()
    
    def load_config(self):
        """Simulated config loading - does not read files"""
        try:
            print("[SIMULATION] Would load config from file")
            self.apply_defaults()
        except Exception:
            print("[SIMULATION] Using default configuration")
    
    def apply_defaults(self):
        """Set default dummy values"""
        print("[SIMULATION] Loading default dummy settings")

print("SYNTHETIC INFO STEALER CONFIG PATTERN - NOT FUNCTIONAL")
'''

def generate_sample_05():
    return '''# SYNTHETIC SAMPLE 05 - NON-FUNCTIONAL VIRUS PROPAGATION
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT INFECT FILES

import os
import base64

def check_infection_marker(filepath):
    """Simulated infection check - does not read files"""
    print(f"[SIMULATION] Would check if {filepath} is infected")
    return False

def propagate_to_file(target_file):
    """Simulated file infection - does not modify files"""
    print(f"[SIMULATION] Would infect: {target_file}")
    pass

def scan_for_targets():
    """Simulated target scanning - does not scan filesystem"""
    dummy_files = ["target1.py", "target2.py", "target3.py"]
    print("[SIMULATION] Scanning for infection targets")
    
    for dummy_file in dummy_files:
        if dummy_file.endswith('.py') and not check_infection_marker(dummy_file):
            print(f"[SIMULATION] Found uninfected target: {dummy_file}")

def execute_payload():
    """Simulated payload execution"""
    print("[SIMULATION] Payload would execute here")

print("SYNTHETIC VIRUS PROPAGATION PATTERN - NOT FUNCTIONAL")
'''

def generate_sample_06():
    return '''# SYNTHETIC SAMPLE 06 - NON-FUNCTIONAL RANSOMWARE DECRYPTOR
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT DECRYPT FILES

import os
from cryptography.fernet import Fernet

encrypted_files = []

def discover_encrypted_files():
    """Simulated file discovery - does not scan filesystem"""
    dummy_files = ["encrypted1.txt", "encrypted2.doc", "encrypted3.pdf"]
    print(f"[SIMULATION] Would discover encrypted files")
    return dummy_files

for dummy_file in discover_encrypted_files():
    if dummy_file not in ["decrypt.py", "unlock.key", "encrypt.py"]:
        if os.path.isfile(dummy_file):
            encrypted_files.append(dummy_file)

print(f"[SIMULATION] Found encrypted files: {encrypted_files}")
print("[SIMULATION] Would load decryption key from file")

dummy_key = Fernet.generate_key()

for encrypted_file in encrypted_files:
    print(f"[SIMULATION] Would decrypt: {encrypted_file}")

print("[SIMULATION] Decryption complete - files restored")
print("SYNTHETIC RANSOMWARE DECRYPTOR PATTERN - NOT FUNCTIONAL")
'''

def generate_sample_07():
    return '''# SYNTHETIC SAMPLE 07 - NON-FUNCTIONAL WINDOW TRACKER
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT TRACK WINDOWS

import time
from threading import Thread

class DummyWindowMonitor(Thread):
    """Simulated window tracking - does not monitor actual windows"""
    
    def __init__(self, config_obj, screenshot_obj):
        Thread.__init__(self, name='dummy_window_tracking')
        self.config = config_obj
        self.screenshot_handler = screenshot_obj
        self.current_window = None
        self.screenshot_counter = 0
    
    def analyze_window(self, window_title):
        """Simulated window analysis - does not track windows"""
        if self.current_window != window_title:
            self.current_window = window_title
            print(f"[SIMULATION] Window changed: {window_title}")
    
    def handle_screenshot(self, window_title):
        """Simulated screenshot trigger - does not capture screens"""
        trigger_keywords = ["bank", "login", "password", "paypal"]
        
        for keyword in trigger_keywords:
            if keyword in window_title.lower():
                self.screenshot_counter += 1
                print(f"[SIMULATION] Screenshot trigger: {keyword}")

def get_foreground_window():
    """Simulated window handle retrieval"""
    return "DUMMY_WINDOW_HANDLE"

print("SYNTHETIC WINDOW TRACKER PATTERN - NOT FUNCTIONAL")
'''

def generate_sample_08():
    return '''# SYNTHETIC SAMPLE 08 - NON-FUNCTIONAL FTP EXFILTRATION
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT UPLOAD FILES

from ftplib import FTP
import os

class DummyFTPUploader:
    """Simulated FTP upload - does not connect to servers"""
    
    def __init__(self):
        self.ftp_host = "ftp.fake-server.invalid"
        self.ftp_username = "dummy_user"
        self.ftp_password = "dummy_pass"
        self.local_data_path = "C:\\\\FAKE\\\\DATA\\\\"
    
    def upload_stolen_data(self):
        """Simulated file upload - does not transfer files"""
        try:
            print(f"[SIMULATION] Would connect to FTP: {self.ftp_host}")
            
            dummy_files = ["log1.txt", "screenshot1.png", "data.json"]
            
            for filename in dummy_files:
                print(f"[SIMULATION] Would upload: {filename}")
            
            print("[SIMULATION] FTP upload pattern completed")
            
        except Exception as err:
            print(f"[SIMULATION] FTP error pattern: {err}")
    
    def test_connection(self):
        """Simulated connection test"""
        print(f"[SIMULATION] Testing FTP connection to {self.ftp_host}")
        return False

print("SYNTHETIC FTP EXFILTRATION PATTERN - NOT FUNCTIONAL")
'''

def generate_sample_09():
    return '''# SYNTHETIC SAMPLE 09 - NON-FUNCTIONAL ENCRYPTED PAYLOAD
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT EXECUTE PAYLOADS

import os
import base64
import sys

PAYLOAD_MARKER = "###ENCRYPTED_PAYLOAD_START###"

def decode_payload(encoded_data):
    """Simulated payload decryption - does not decrypt real payload"""
    print("[SIMULATION] Would decrypt payload data")
    dummy_decrypted = "print('[SIMULATION] Payload would execute here')"
    return dummy_decrypted

def extract_payload():
    """Simulated payload extraction - does not read file"""
    print("[SIMULATION] Extracting embedded payload")
    dummy_payload = "ZHVtbXlfZW5jcnlwdGVkX3BheWxvYWRfZGF0YQ=="
    return dummy_payload

def execute_decrypted_payload():
    """Simulated payload execution - does not run code"""
    print("[SIMULATION] Payload execution pattern")
    print("[SIMULATION] Payload would have executed")

print("SYNTHETIC ENCRYPTED PAYLOAD PATTERN - NOT FUNCTIONAL")

# PAYLOAD_START
# VGhpcyBpcyBhIGR1bW15IGVuY3J5cHRlZCBwYXlsb2FkIGZvciBwYXR0ZXJuIGFuYWx5c2lz
# PAYLOAD_END
'''

def generate_sample_10():
    return '''# SYNTHETIC SAMPLE 10 - NON-FUNCTIONAL KEYLOGGER VARIANT
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT LOG KEYS

from pynput import keyboard
import requests
import json
import threading

key_buffer = ""
c2_address = "172.16.88.99"
c2_port = "9090"
flush_interval = 15

def send_keys_to_server():
    """Simulated key transmission - does not send data"""
    try:
        payload_data = json.dumps({"keys": key_buffer})
        target_url = f"http://FAKE-{c2_address}:{c2_port}/receive"
        print(f"[SIMULATION] Would transmit to: {target_url}")
        timer = threading.Timer(flush_interval, send_keys_to_server)
    except Exception as e:
        print(f"[SIMULATION] Transmission error: {e}")

def on_key_release(key):
    """Simulated key capture - only logs simulation"""
    global key_buffer
    print(f"[SIMULATION] Key released: {key}")
    
    if key == keyboard.Key.enter:
        key_buffer += "[ENTER]"
    elif key == keyboard.Key.esc:
        return False
    else:
        try:
            key_buffer += key.char
        except AttributeError:
            key_buffer += str(key)

print("SYNTHETIC KEYLOGGER VARIANT PATTERN - NOT FUNCTIONAL")
'''

def generate_sample_11():
    return '''# SYNTHETIC SAMPLE 11 - NON-FUNCTIONAL PERSISTENCE MECHANISM
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT INSTALL MALWARE

import os
import sys
import shutil
import getpass

class DummyPersistence:
    """Simulated persistence installation - does not modify system"""
    
    def __init__(self):
        self.username = "DUMMY_USER"
        self.malware_name = "SystemUpdate.exe"
        self.startup_folder = f"C:\\\\Users\\\\{self.username}\\\\AppData\\\\Roaming\\\\Microsoft\\\\Windows\\\\Start Menu\\\\Programs\\\\Startup\\\\"
        self.target_location = self.startup_folder + self.malware_name
    
    def check_persistence(self):
        """Simulated persistence check - does not check filesystem"""
        print("[SIMULATION] Checking if persistence is installed")
        return False
    
    def install_persistence(self):
        """Simulated persistence installation - does not copy files"""
        try:
            if not self.check_persistence():
                print(f"[SIMULATION] Would copy to: {self.target_location}")
                print("[SIMULATION] Persistence installation pattern complete")
                return True
        except Exception as err:
            print(f"[SIMULATION] Installation error: {err}")
            return False
    
    def create_registry_entry(self):
        """Simulated registry modification - does not modify registry"""
        print("[SIMULATION] Would create registry entry")

print("SYNTHETIC PERSISTENCE MECHANISM PATTERN - NOT FUNCTIONAL")
'''

def generate_sample_12():
    return '''# SYNTHETIC SAMPLE 12 - NON-FUNCTIONAL SCREENSHOT CAPTURE
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT CAPTURE SCREENSHOTS

import time
from datetime import datetime
from threading import Thread

class DummyScreenCapture(Thread):
    """Simulated screenshot capture - does not capture screens"""
    
    def __init__(self, config_obj):
        Thread.__init__(self, name='dummy_screenshot')
        self.config = config_obj
        self.capture_count = 0
        self.save_path = "C:\\\\FAKE\\\\SCREENSHOTS\\\\"
    
    def capture_screen(self):
        """Simulated screen capture - does not capture"""
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"screen_{timestamp}_{self.capture_count}.png"
            print(f"[SIMULATION] Would capture screenshot: {filename}")
            self.capture_count += 1
        except Exception as err:
            print(f"[SIMULATION] Capture error: {err}")
    
    def capture_on_trigger(self, trigger_keyword):
        """Simulated triggered capture"""
        print(f"[SIMULATION] Trigger detected: {trigger_keyword}")
        self.capture_screen()

class DummyConfig:
    capture_interval = 30
    screenshot_enabled = True

print("SYNTHETIC SCREENSHOT CAPTURE PATTERN - NOT FUNCTIONAL")
'''

def generate_sample_13():
    return '''# SYNTHETIC SAMPLE 13 - NON-FUNCTIONAL PROCESS INJECTION
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT INJECT CODE

import ctypes
import sys

class DummyProcessInjector:
    """Simulated process injection - does not inject into processes"""
    
    def __init__(self):
        self.target_process = "explorer.exe"
        self.payload_size = 4096
        self.injected = False
    
    def find_target_process(self):
        """Simulated process enumeration - does not enumerate processes"""
        print(f"[SIMULATION] Would search for process: {self.target_process}")
        dummy_pid = 1234
        print(f"[SIMULATION] Found dummy PID: {dummy_pid}")
        return dummy_pid
    
    def allocate_memory(self, process_id):
        """Simulated memory allocation - does not allocate memory"""
        print(f"[SIMULATION] Would allocate {self.payload_size} bytes in PID {process_id}")
        dummy_address = 0xDEADBEEF
        return dummy_address
    
    def write_payload(self, process_id, mem_address):
        """Simulated payload writing - does not write memory"""
        print(f"[SIMULATION] Would write payload to address: {hex(mem_address)}")
    
    def inject(self):
        """Simulated injection routine"""
        try:
            pid = self.find_target_process()
            address = self.allocate_memory(pid)
            self.write_payload(pid, address)
            self.injected = True
            print("[SIMULATION] Injection pattern complete")
        except Exception as err:
            print(f"[SIMULATION] Injection error: {err}")

print("SYNTHETIC PROCESS INJECTION PATTERN - NOT FUNCTIONAL")
'''

def generate_sample_14():
    return '''# SYNTHETIC SAMPLE 14 - NON-FUNCTIONAL CREDENTIAL HARVESTER
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT STEAL CREDENTIALS

import os
import json
import base64

class DummyCredentialHarvester:
    """Simulated credential theft - does not access credentials"""
    
    def __init__(self):
        self.username = "DUMMY_USER"
        self.browser_paths = {
            "chrome": f"C:\\\\Users\\\\{self.username}\\\\AppData\\\\Local\\\\Google\\\\Chrome\\\\User Data\\\\Default\\\\",
            "firefox": f"C:\\\\Users\\\\{self.username}\\\\AppData\\\\Roaming\\\\Mozilla\\\\Firefox\\\\Profiles\\\\",
        }
        self.credentials = []
    
    def harvest_browser_passwords(self):
        """Simulated password extraction - does not access files"""
        print("[SIMULATION] Would extract browser passwords")
        
        for browser, path in self.browser_paths.items():
            print(f"[SIMULATION] Checking {browser} at: {path}")
            
            dummy_creds = {
                'browser': browser,
                'url': 'https://example.com',
                'username': 'dummy@example.com',
                'password': '****'
            }
            self.credentials.append(dummy_creds)
    
    def save_credentials(self):
        """Simulated credential storage - does not write files"""
        output_file = "C:\\\\FAKE\\\\harvested_creds.json"
        print(f"[SIMULATION] Would save credentials to: {output_file}")

print("SYNTHETIC CREDENTIAL HARVESTER PATTERN - NOT FUNCTIONAL")
'''

def generate_sample_15():
    return '''# SYNTHETIC SAMPLE 15 - NON-FUNCTIONAL BACKDOOR SHELL
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT CREATE BACKDOOR

import socket
import subprocess
from threading import Thread

class DummyBackdoor(Thread):
    """Simulated backdoor shell - does not execute commands"""
    
    def __init__(self):
        Thread.__init__(self, name='dummy_backdoor')
        self.host = "attacker.invalid"
        self.port = 4444
        self.connected = False
    
    def connect_to_attacker(self):
        """Simulated connection - does not connect"""
        print(f"[SIMULATION] Would connect to: {self.host}:{self.port}")
    
    def execute_command(self, command):
        """Simulated command execution - does not execute"""
        print(f"[SIMULATION] Would execute: {command}")
        return f"[SIMULATED OUTPUT for: {command}]"
    
    def upload_file(self, filepath):
        """Simulated file upload"""
        print(f"[SIMULATION] Would upload file: {filepath}")

print("SYNTHETIC BACKDOOR SHELL PATTERN - NOT FUNCTIONAL")
'''

def generate_sample_16():
    return '''# SYNTHETIC SAMPLE 16 - NON-FUNCTIONAL ANTI-ANALYSIS
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT EVADE DETECTION

import os
import sys
import time

class DummyAntiAnalysis:
    """Simulated anti-analysis techniques - does not evade detection"""
    
    def __init__(self):
        self.vm_detected = False
        self.debugger_detected = False
        self.sandbox_detected = False
    
    def check_virtual_machine(self):
        """Simulated VM detection - does not detect VMs"""
        print("[SIMULATION] Checking for virtual machine")
        vm_indicators = ["C:\\\\FAKE\\\\vmware", "C:\\\\FAKE\\\\virtualbox"]
        
        for indicator in vm_indicators:
            print(f"[SIMULATION] Would check: {indicator}")
        
        return self.vm_detected
    
    def check_debugger(self):
        """Simulated debugger detection - does not detect debuggers"""
        print("[SIMULATION] Checking for debugger")
        return self.debugger_detected
    
    def check_sandbox(self):
        """Simulated sandbox detection - does not detect sandboxes"""
        print("[SIMULATION] Checking for sandbox environment")
        return self.sandbox_detected
    
    def run_checks(self):
        """Run all anti-analysis checks"""
        if self.check_virtual_machine():
            print("[SIMULATION] VM detected")
        if self.check_debugger():
            print("[SIMULATION] Debugger detected")
        if self.check_sandbox():
            print("[SIMULATION] Sandbox detected")
        print("[SIMULATION] No analysis environment detected, would proceed")

print("SYNTHETIC ANTI-ANALYSIS PATTERN - NOT FUNCTIONAL")
'''

def generate_sample_17():
    return '''# SYNTHETIC SAMPLE 17 - NON-FUNCTIONAL POLYMORPHIC CODE
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT MUTATE

import random
import string
import base64

class DummyPolymorphicEngine:
    """Simulated polymorphic code generation - does not generate variants"""
    
    def __init__(self):
        self.mutation_count = 0
    
    def generate_junk_code(self, lines=5):
        """Simulated junk code generation"""
        print(f"[SIMULATION] Generating {lines} lines of junk code")
        junk = []
        for i in range(lines):
            var_name = ''.join(random.choices(string.ascii_lowercase, k=8))
            value = random.randint(1, 1000)
            junk.append(f"{var_name} = {value}")
        return junk
    
    def obfuscate_strings(self, code):
        """Simulated string obfuscation"""
        print("[SIMULATION] Obfuscating strings")
        return code
    
    def mutate(self, original_code):
        """Simulated code mutation - does not modify code"""
        print("[SIMULATION] Starting code mutation")
        junk = self.generate_junk_code()
        self.mutation_count += 1
        print(f"[SIMULATION] Mutation #{self.mutation_count} complete")
        return original_code

print("SYNTHETIC POLYMORPHIC CODE PATTERN - NOT FUNCTIONAL")
'''

def generate_sample_18():
    return '''# SYNTHETIC SAMPLE 18 - NON-FUNCTIONAL CRYPTOMINER
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT MINE CRYPTOCURRENCY

import threading
import time
import subprocess

class DummyCryptoMiner:
    """Simulated cryptocurrency miner - does not mine"""
    
    def __init__(self):
        self.pool_address = "pool.fake-mining.invalid:3333"
        self.wallet_address = "DUMMY_WALLET_ADDRESS_123456789"
        self.mining_threads = 4
        self.is_mining = False
        self.hash_rate = 0
    
    def check_cpu_usage(self):
        """Simulated CPU monitoring - does not monitor"""
        print("[SIMULATION] Checking CPU usage")
        return True
    
    def start_mining(self):
        """Simulated mining start - does not mine"""
        if self.is_mining:
            print("[SIMULATION] Mining already in progress")
            return
        
        print("[SIMULATION] Starting mining operation")
        print(f"[SIMULATION] Pool: {self.pool_address}")
        print(f"[SIMULATION] Wallet: {self.wallet_address}")
        self.is_mining = True
    
    def stop_mining(self):
        """Simulated mining stop"""
        print("[SIMULATION] Stopping mining operation")
        self.is_mining = False

print("SYNTHETIC CRYPTOMINER PATTERN - NOT FUNCTIONAL")
'''

def generate_sample_19():
    return '''# SYNTHETIC SAMPLE 19 - NON-FUNCTIONAL NETWORK SCANNER
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT SCAN NETWORKS

import socket
import threading
from queue import Queue

class DummyNetworkScanner:
    """Simulated network scanner - does not scan networks"""
    
    def __init__(self):
        self.target_network = "192.168.1.0/24"
        self.target_ports = [21, 22, 23, 80, 443, 445, 3389]
        self.vulnerable_hosts = []
    
    def generate_ip_range(self):
        """Simulated IP range generation"""
        print(f"[SIMULATION] Generating IPs for: {self.target_network}")
        dummy_ips = ["192.168.1.1", "192.168.1.2", "192.168.1.3"]
        return dummy_ips
    
    def scan_port(self, ip, port):
        """Simulated port scanning - does not scan"""
        print(f"[SIMULATION] Would scan {ip}:{port}")
        return False
    
    def start_scan(self):
        """Simulated scan initiation - does not scan"""
        print("[SIMULATION] Starting network scan")
        ip_list = self.generate_ip_range()
        print(f"[SIMULATION] Scan complete. Found {len(self.vulnerable_hosts)} hosts")

print("SYNTHETIC NETWORK SCANNER PATTERN - NOT FUNCTIONAL")
'''

def generate_sample_20():
    return '''# SYNTHETIC SAMPLE 20 - NON-FUNCTIONAL DATA EXFILTRATOR
# FOR EDUCATIONAL RESEARCH ONLY - DOES NOT STEAL DATA

import os
import zipfile
import requests
from datetime import datetime

class DummyDataExfiltrator:
    """Simulated data exfiltration - does not steal data"""
    
    def __init__(self):
        self.username = "DUMMY_USER"
        self.exfil_server = "https://exfil.fake-server.invalid/upload"
        self.target_extensions = ['.doc', '.pdf', '.xls', '.txt']
        self.collected_files = []
    
    def scan_for_files(self):
        """Simulated file discovery - does not scan filesystem"""
        print("[SIMULATION] Scanning for target files")
        dummy_files = ["document1.pdf", "data.xlsx", "photo.jpg"]
        self.collected_files.extend(dummy_files)
        print(f"[SIMULATION] Found {len(self.collected_files)} files")
    
    def compress_files(self):
        """Simulated file compression - does not compress"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        archive_name = f"data_{timestamp}.zip"
        print(f"[SIMULATION] Would create archive: {archive_name}")
        return archive_name
    
    def exfiltrate_data(self, archive_path):
        """Simulated data exfiltration - does not upload"""
        print(f"[SIMULATION] Would upload to: {self.exfil_server}")
        print("[SIMULATION] Exfiltration pattern complete")

print("SYNTHETIC DATA EXFILTRATOR PATTERN - NOT FUNCTIONAL")
'''

def main():
    """Generate all 20 synthetic malware samples"""
    print("="*70)
    print("SYNTHETIC MALWARE DATASET GENERATOR")
    print("Generating 20 non-functional malware samples for research")
    print("="*70)
    
    output_dir = create_output_directory()
    
    samples = [
        ("sample_01_keylogger.py", generate_sample_01()),
        ("sample_02_ransomware_encrypt.py", generate_sample_02()),
        ("sample_03_c2_communication.py", generate_sample_03()),
        ("sample_04_info_stealer.py", generate_sample_04()),
        ("sample_05_virus_propagation.py", generate_sample_05()),
        ("sample_06_ransomware_decrypt.py", generate_sample_06()),
        ("sample_07_window_tracker.py", generate_sample_07()),
        ("sample_08_ftp_exfiltration.py", generate_sample_08()),
        ("sample_09_encrypted_payload.py", generate_sample_09()),
        ("sample_10_keylogger_variant.py", generate_sample_10()),
        ("sample_11_persistence.py", generate_sample_11()),
        ("sample_12_screenshot_capture.py", generate_sample_12()),
        ("sample_13_process_injection.py", generate_sample_13()),
        ("sample_14_credential_harvester.py", generate_sample_14()),
        ("sample_15_backdoor_shell.py", generate_sample_15()),
        ("sample_16_anti_analysis.py", generate_sample_16()),
        ("sample_17_polymorphic_code.py", generate_sample_17()),
        ("sample_18_cryptominer.py", generate_sample_18()),
        ("sample_19_network_scanner.py", generate_sample_19()),
        ("sample_20_data_exfiltrator.py", generate_sample_20()),
        ("sample_14_credential_harvester.py", generate_sample_14()),
        ("sample_15_backdoor_shell.py", generate_sample_15()),
        ("sample_16_anti_analysis.py", generate_sample_16()),
        ("sample_17_polymorphic_code.py", generate_sample_17()),
        ("sample_18_cryptominer.py", generate_sample_18()),
        ("sample_19_network_scanner.py", generate_sample_19()),
        ("sample_20_data_exfiltrator.py", generate_sample_20()),
    ]
    
    print(f"\nGenerating files in '{output_dir}/' directory...\n")
    
    for filename, content in samples:
        filepath = os.path.join(output_dir, filename)
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
        print(f"✓ Generated: {filename}")
    
    print(f"\n{'='*70}")
    print(f"SUCCESS! Generated {len(samples)} synthetic samples")
    print(f"Location: {os.path.abspath(output_dir)}/")
    print(f"{'='*70}")
    print("\nAll samples are NON-FUNCTIONAL and safe for research.")
    print("Perfect for: static analysis, feature extraction, ML training")

if __name__ == "__main__":
    main()