import random
import os
from datetime import datetime, timedelta

FAKE_IPS = [
    "192.168.1.105", "45.33.32.156", "103.21.244.0",
    "185.220.101.50", "23.129.64.131", "198.54.117.200",
    "80.82.77.33"
]

FAKE_USERS = ["root", "admin", "ubuntu", "deploy", "test", "oracle"]
REAL_USER  = "john"

def timestamp(dt):
    return dt.strftime("%b %d %H:%M:%S %Y")

def generate_brute_force(f, base_time, ip=None, count=8):
    ip = ip or random.choice(FAKE_IPS)
    print(f"  Generating brute force from {ip}")
    for i in range(count):
        t = base_time + timedelta(seconds=i * 6)
        user = random.choice(FAKE_USERS)
        f.write(f"{timestamp(t)} macbook sshd[1234]: Failed password for {user} "
                f"from {ip} port {random.randint(40000,60000)} ssh2\n")

def generate_successful_login(f, base_time, ip=None):
    ip = ip or random.choice(FAKE_IPS)
    f.write(f"{timestamp(base_time)} macbook sshd[1234]: Accepted password for "
            f"{REAL_USER} from {ip} port 52345 ssh2\n")

def generate_priv_esc(f, base_time):
    suspicious_user = "guest"
    print(f"  Generating privilege escalation by {suspicious_user}")
    f.write(f"{timestamp(base_time)} macbook sudo[5678]: {suspicious_user} : "
            f"TTY=ttys001 ; PWD=/home/{suspicious_user} ; USER=root ; COMMAND=/bin/bash\n")

def generate_after_hours_login(f, base_time):
    night_time = base_time.replace(hour=2, minute=47, second=0)
    ip = random.choice(FAKE_IPS)
    print(f"  Generating after-hours login at {night_time.strftime('%H:%M')}")
    f.write(f"{timestamp(night_time)} macbook sshd[1234]: Accepted password for "
            f"{REAL_USER} from {ip} port 54321 ssh2\n")

def generate_normal_activity(f, base_time):
    for i in range(10):
        t = base_time + timedelta(minutes=i * 5)
        f.write(f"{timestamp(t)} macbook sshd[1234]: Accepted password for "
                f"{REAL_USER} from 192.168.1.1 port 52300 ssh2\n")

def main():
    output_path = "data/sample_logs/test_auth.log"
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    base = datetime.now().replace(hour=14, minute=0, second=0, microsecond=0)

    print("\n[*] Generating simulated attack log...")

    with open(output_path, "w") as f:
        print("  Writing normal activity...")
        generate_normal_activity(f, base)

        generate_brute_force(f, base + timedelta(minutes=30))
        generate_successful_login(f, base + timedelta(minutes=31))
        generate_priv_esc(f, base + timedelta(minutes=35))
        generate_after_hours_login(f, base)

    print(f"\n[+] Log file written to: {output_path}")

    with open(output_path, "r") as f:
        lines = f.readlines()
    print(f"[+] Total lines generated: {len(lines)}\n")

if __name__ == "__main__":
    main()