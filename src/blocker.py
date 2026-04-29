import os

def block_ip(ip):
    print(f"[ACTION] Blocking {ip}")
    os.system(f"sudo ufw deny from {ip}")
