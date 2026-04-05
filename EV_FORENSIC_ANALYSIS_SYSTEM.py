# EV FORENSIC ANALYSIS FRAMEWORK (FINAL – AUTO-UPGRADE VERSION)
import os
import json
import hashlib
import sqlite3
import datetime
import tkinter as tk
from tkinter import filedialog
from fpdf import FPDF
import socket
import uuid
from blake3 import blake3
import psutil

DB_NAME = "evidence.db"

# ---------------- DATABASE ----------------
def get_connection():
    return sqlite3.connect(DB_NAME, timeout=10, check_same_thread=False)

def create_database():
    conn = get_connection()
    c = conn.cursor()

    # Create evidence table if not exists
    c.execute("""CREATE TABLE IF NOT EXISTS evidence (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        uid TEXT,
        file_path TEXT,
        sha256 TEXT,
        timestamp TEXT,
        charger_id TEXT,
        attack_type TEXT
    )""")

    # Create custody table if not exists
    c.execute("""CREATE TABLE IF NOT EXISTS custody (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        evidence_id INTEGER,
        user TEXT,
        action TEXT,
        device TEXT,
        timestamp TEXT
    )""")

    # Auto-upgrade evidence table
    c.execute("PRAGMA table_info(evidence)")
    ev_cols = [col[1] for col in c.fetchall()]
    if "uid" not in ev_cols:
        try:
            c.execute("ALTER TABLE evidence ADD COLUMN uid TEXT")
        except:
            pass
    if "blake3" not in ev_cols:
        try:
            c.execute("ALTER TABLE evidence ADD COLUMN blake3 TEXT")
        except:
            pass

    # Auto-upgrade custody table
    c.execute("PRAGMA table_info(custody)")
    custody_cols = [col[1] for col in c.fetchall()]
    if "user" not in custody_cols:
        try:
            c.execute("ALTER TABLE custody ADD COLUMN user TEXT")
        except:
            pass
    if "device" not in custody_cols:
        try:    
            c.execute("ALTER TABLE custody ADD COLUMN device TEXT")
        except:
            pass

    conn.commit()
    conn.close()

# ---------------- HASH ----------------
def generate_hash(file_path):
    import hashlib
    sha = hashlib.sha256()
    b3 = blake3()

    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(8192)
            if not chunk:
                break
            sha.update(chunk)
            b3.update(chunk)

    return sha.hexdigest(), b3.hexdigest()

# ---------------- PARSER ----------------
def parse_log_file(file_path):
    events = []
    with open(file_path, "r") as f:
        for line in f:
            parts = line.strip().split(" ", 2)
            if len(parts) >= 3:
                timestamp = parts[0] + " " + parts[1]
                event = parts[2]

                attack = "Normal"
                if "unauthorized" in event.lower():
                    attack = "Intrusion Attack"
                elif "failed" in event.lower():
                    attack = "Authentication Attack"
                elif "disconnect" in event.lower():
                    attack = "DoS Attack"

                events.append({
                    "timestamp": timestamp,
                    "event": event,
                    "attack": attack
                })
    return events

# ---------------- ATTACK DETECTION ----------------
def detect_attack_from_logs(file_path):
    try:
        events = parse_log_file(file_path)
        attacks = set([e['attack'] for e in events if e['attack'] != "Normal"])
        return ", ".join(attacks) if attacks else "Normal"
    except:
        return "Unknown"

# ---------------- CUSTODY ----------------
def add_custody(eid, action, user="Admin"):
    conn = get_connection()
    c = conn.cursor()
    device = socket.gethostname()
    time = str(datetime.datetime.now())

    c.execute("INSERT INTO custody (evidence_id, user, action, device, timestamp) VALUES (?, ?, ?, ?, ?)",
              (eid, user, action, device, time))

    conn.commit()
    conn.close()

# ---------------- STORE ----------------
def store_evidence(file_path, sha, b3_hash, charger, attack, user="Admin"):
    conn = get_connection()
    c = conn.cursor()
    time = str(datetime.datetime.now())
    uid = str(uuid.uuid4())  # Unique identifier for each evidence

    c.execute("""INSERT INTO evidence 
        (uid, file_path, sha256, blake3, timestamp, charger_id, attack_type)
        VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (uid, file_path, sha, b3_hash, time, charger, attack))

    eid = c.lastrowid
    conn.commit()
    conn.close()

    add_custody(eid, "Evidence Collected", user)
    return uid

# ---------------- VIEW CUSTODY ----------------
def view_custody():
    conn = get_connection()
    c = conn.cursor()

    c.execute("""SELECT e.uid, e.file_path, c.user, c.action, c.device, c.timestamp
                 FROM custody c
                 JOIN evidence e ON e.id = c.evidence_id
                 ORDER BY c.timestamp ASC""")

    rows = c.fetchall()
    conn.close()

    output.delete("1.0", tk.END)
    output.insert(tk.END, "📜 Chain of Custody Records\n\n")

    if not rows:
        output.insert(tk.END, "No records found\n")
        return

    current_uid = None
    for uid, path, user, action, device, ts in rows:
        if uid != current_uid:
            output.insert(tk.END, f"\nUID: {uid}\nFile: {path}\n", "normal")
            current_uid = uid
        tag = "alert" if "Tampering" in action else "normal"
        output.insert(tk.END, f"  [{ts}] {user} ({device}) → {action}\n", tag)

# ---------------- TIMELINE ----------------
def timeline():
    file_path = filedialog.askopenfilename()

    try:
        if file_path.endswith(".json"):
            with open(file_path, "r") as f:
                logs = json.load(f)
        else:
            logs = parse_log_file(file_path)

        output.delete("1.0", tk.END)
        output.insert(tk.END, "\n🔎 Attack Timeline\n")

        for e in logs:
            tag = "alert" if e.get("attack") != "Normal" else "normal"
            line = f"{e['timestamp']} → {e['event']} ({e.get('attack','')})\n"
            output.insert(tk.END, line, tag)

    except:
        log("❌ Error reading file")

# ---------------- VERIFY ----------------
def verify(user="Admin"):
    conn = get_connection()
    c = conn.cursor()

    c.execute("SELECT id, file_path, sha256, blake3 FROM evidence")
    records = c.fetchall()

    for eid, path, old_sha, old_b3 in records:
        if os.path.exists(path):
            new_sha, new_b3 = generate_hash(path)
            if new_sha == old_sha and new_b3 == old_b3:
                log(f"✔ Integrity Verified for {path}")
                add_custody(eid, "Integrity Verified", user)
            else:
                log(f"❌ Tampering Detected for {path}")
                add_custody(eid, "Tampering Detected", user)

    conn.close()

# ---------------- REPORT ----------------
def generate_report(file_path, charger, user_attack, report_name, user="Admin"):
    stats = os.stat(file_path)

    detected_attack = detect_attack_from_logs(file_path)
    final_attack = detected_attack if user_attack.strip() == "" or "optional" in user_attack.lower() else user_attack

    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", size=12)
    process = psutil.Process(os.getpid())

    cpu_usage = psutil.cpu_percent(interval=1)
    memory_info = process.memory_info()
    memory_usage = memory_info.rss / (1024 * 1024)  # in MB

    system_ram = psutil.virtual_memory()
    total_ram = system_ram.total / (1024 * 1024)
    used_ram = system_ram.used / (1024 * 1024)

    pdf.cell(200, 10, "EV Forensic Report", ln=True)
    pdf.cell(200, 10, f"File: {file_path}", ln=True)
    pdf.cell(200, 10, f"Charger ID: {charger}", ln=True)
    pdf.cell(200, 10, f"Attack Type: {final_attack}", ln=True)
    pdf.cell(200, 10, f"Created: {datetime.datetime.fromtimestamp(stats.st_ctime)}", ln=True)
    pdf.cell(200, 10, f"Modified: {datetime.datetime.fromtimestamp(stats.st_mtime)}", ln=True)
    pdf.cell(200, 10, f"Accessed: {datetime.datetime.fromtimestamp(stats.st_atime)}", ln=True)
    pdf.cell(200, 10, f"File Size: {stats.st_size} bytes", ln=True)
    pdf.cell(200, 10, f"File Type: {os.path.splitext(file_path)[1]}", ln=True)
    pdf.cell(200, 10, "Chain of Custody: Maintained", ln=True)
    pdf.cell(200, 10, f"CPU Usage: {cpu_usage}%", ln=True)
    pdf.cell(200, 10, f"Process Memory Usage: {memory_usage:.2f} MB", ln=True)
    pdf.cell(200, 10, f"Total RAM: {total_ram:.2f} MB", ln=True)
    pdf.cell(200, 10, f"Used RAM: {used_ram:.2f} MB", ln=True)

    filename = report_name + "_" + datetime.datetime.now().strftime("%H%M%S") + ".pdf"
    pdf.output(filename)

    log(f"📄 Report Generated: {filename}")
    # Add custody for report generation
    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT id FROM evidence WHERE file_path=?", (file_path,))
    eid = c.fetchone()[0]
    add_custody(eid, "Report Generated", user)
    conn.close()

# ---------------- ACQUIRE ----------------
def acquire():
    file_path = filedialog.askopenfilename()

    charger = charger_entry.get()
    user_attack = attack_entry.get()
    report_name = report_entry.get() or "report"

    sha, b3_hash = generate_hash(file_path)

    uid = store_evidence(file_path, sha, b3_hash, charger, user_attack)
    generate_report(file_path, charger, user_attack, report_name)

    log("✔ Evidence Stored Successfully")
    log(f"Unique ID: {uid}")

# ---------------- UI ----------------
def log(msg):
    output.insert(tk.END, msg + "\n")

create_database()

root = tk.Tk()
root.title("EV Forensic Framework")
root.geometry("1000x600")
root.configure(bg="#0a192f")

frame = tk.Frame(root, bg="#0a192f")
frame.pack(pady=10)

charger_entry = tk.Entry(frame, width=20)
charger_entry.grid(row=0, column=0, padx=10)
charger_entry.insert(0, "Charger ID")

attack_entry = tk.Entry(frame, width=20)
attack_entry.grid(row=0, column=1, padx=10)
attack_entry.insert(0, "Attack Type (optional)")

report_entry = tk.Entry(frame, width=20)
report_entry.grid(row=0, column=2, padx=10)
report_entry.insert(0, "Report Name")

btn_frame = tk.Frame(root, bg="#0a192f")
btn_frame.pack(pady=10)

tk.Button(btn_frame, text="Acquire Evidence", bg="#2563eb", fg="white", command=acquire, width=20).grid(row=0, column=0, padx=10)
tk.Button(btn_frame, text="Verify Integrity", bg="#16a34a", fg="white", command=verify, width=20).grid(row=0, column=1, padx=10)
tk.Button(btn_frame, text="View Timeline", bg="#f59e0b", fg="white", command=timeline, width=20).grid(row=0, column=2, padx=10)
tk.Button(btn_frame, text="Chain of Custody", bg="#7c3aed", fg="white", command=view_custody, width=20).grid(row=0, column=3, padx=10)

output = tk.Text(root, height=20, bg="#020617", fg="white")
output.pack(padx=10, pady=10, fill="both", expand=True)
output.tag_config("alert", foreground="red")
output.tag_config("normal", foreground="white")

root.mainloop()