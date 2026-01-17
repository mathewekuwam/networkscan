import subprocess

def list_windows_accounts():
    try:
        result = subprocess.run(["net", "user"], capture_output=True, text=True)
        print("Windows Accounts Found:\n")
        print(result.stdout)
    except Exception as e:
        print("Error:", e)

list_windows_accounts()
