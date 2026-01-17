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
