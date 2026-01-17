# networkscan

## Overview
This project contains 37 files across 1 programming language(s).

## Technologies Used
- Python

## Project Structure
```
chrome.py
network_scan.py
network_scan1.py
network_scan_20260116_010141.csv
network_scan_20260116_010141.json
network_scan_20260116_010141.txt
network_scan_20260116_010425.csv
network_scan_20260116_010425.json
network_scan_20260116_010425.txt
network_scan_20260116_010739.csv
network_scan_20260116_010739.json
network_scan_20260116_010739.txt
network_scan_20260116_011027.csv
network_scan_20260116_011027.json
network_scan_20260116_011027.txt
```

## Installation


## Usage

Provide instructions on how to run/use the project.

## Code Examples

### chrome.py
```py
import os

def list_chrome_profiles():
    chrome_path = os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\User Data")
    if os.path.exists(chrome_path):
        profiles = [p for p in os.listdir(chrome_path) if p.startswith("Profile")]
        print("Chrome Profiles Found:", profiles)
    else:
        print("Chrome not installed or path not found.")

list_chrome_profiles()
...
```

### outlook.py
```py
import winreg

def list_outlook_accounts():
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                             r"Software\Microsoft\Office\16.0\Outlook\Profiles")
        i = 0
        while True:
            try:
                subkey_name = winreg.EnumKey(key, i)
                print("Outlook Profile:", subkey_name)
                i += 1
            except OSError:
                break
    except Exception as e:
        print("Error:", e)

list_outlook_accounts()
...
```

## Features

- List key features here
- Feature 2
- Feature 3

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## License

Specify your license here.

## Contact

Add your contact information or links to your profile.

---
*This README was generated on 2026-01-17*
