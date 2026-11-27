import argparse, re, subprocess
from collections import Counter
from pathlib import Path

FAIL_RE = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}).*Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
OK_RE = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}).*Accepted password for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host")
    p.add_argument("--user", default="msfadmin")
    p.add_argument("--remote-log", default="/var/log/auth.log")
    p.add_argument("--local-log", default="auth.log")
    p.add_argument("--out", default="attack_report.txt")
    p.add_argument("--local-only", action="store_true")
    a = p.parse_args()

    log_file = Path(a.local_log)
    if not a.local_only:
        subprocess.run(["scp", f"{a.user}@{a.host}:{a.remote_log}", str(log_file)], check=True)

    ips, users, ok, times = Counter(), Counter(), [], []
    for line in log_file.read_text(errors="ignore").splitlines():
        if m := FAIL_RE.search(line):
            times.append(m["ts"]); ips[m["ip"]] += 1; users[m["user"]] += 1
        elif m := OK_RE.search(line):
            times.append(m["ts"]); ok.append(f"{m['ts']} | {m['user']} | {m['ip']}")

    window = f"{times[0]} -> {times[-1]}" if times else "N/A"
    report = "\n".join([
        "=== SSH FORENSIC REPORT ===",
        f"Window: {window}",
        f"Failed attempts: {sum(ips.values())}",
        f"Successful logins: {len(ok)}",
        "By IP: " + (", ".join(f"{k} ({v})" for k, v in ips.most_common()) or "None"),
        "By User: " + (", ".join(f"{k} ({v})" for k, v in users.most_common()) or "None"),
        "Accepted: " + (", ".join(ok) or "None"),
    ]) + "\n"
    Path(a.out).write_text(report)
    print(report)

if __name__ == "__main__":
    main()
