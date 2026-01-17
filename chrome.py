import os

def list_chrome_profiles():
    chrome_path = os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\User Data")
    if os.path.exists(chrome_path):
        profiles = [p for p in os.listdir(chrome_path) if p.startswith("Profile")]
        print("Chrome Profiles Found:", profiles)
    else:
        print("Chrome not installed or path not found.")

list_chrome_profiles()
