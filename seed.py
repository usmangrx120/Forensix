"""
Seed the Digital Forensics Management System with demo data.

Run:  python3 seed.py
- Creates forensics.db from schema.sql (deletes any existing one).
- Creates an admin account: admin@forensics.local / admin123
- Creates 4 demo users (password student123 for all of them).
- Creates 7 cases across 6 case types (1 closed, 6 active), 19 evidence
  items, a full chain-of-custody log for every item, and 9 lab analysis
  requests (3 completed with results, 3 in progress, 3 pending).
"""
import hashlib
import os
import sqlite3

from werkzeug.security import generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "forensics.db")


def seed():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    db = sqlite3.connect(DB_PATH)
    with open(os.path.join(BASE_DIR, "schema.sql")) as f:
        db.executescript(f.read())

    users = [
        ("Super Admin", "super@forensics.local", "super123", "super-admin", 1),
        ("Lab Admin", "admin@forensics.local", "admin123", "admin", 1),
        ("Lead Investigator", "lead@student.uol.edu.pk", "student123",
         "lead-investigator", 0),
        ("Ayesha Khan", "ayesha@student.uol.edu.pk", "student123", "investigator", 0),
        ("Bilal Ahmed", "bilal@student.uol.edu.pk", "student123", "investigator", 0),
        ("Hira Fatima", "hira@student.uol.edu.pk", "student123", "forensic-analyst", 0),
        ("Danish Ali", "danish@student.uol.edu.pk", "student123", "investigator", 0),
        ("Trainee Student", "trainee@student.uol.edu.pk", "student123", "student", 0),
    ]
    for name, email, password, role, is_admin in users:
        db.execute(
            "INSERT INTO users (name, email, password_hash, role, is_admin) "
            "VALUES (?, ?, ?, ?, ?)",
            (name, email, generate_password_hash(password), role, is_admin),
        )
    db.commit()
    user_id = {row[1]: row[0] for row in db.execute("SELECT id, email FROM users")}

    # (case_number, title, type, status, lead, description, opened, closed, created_by)
    cases = [
        ("FR-2026-001", "Phishing Email Investigation — Finance Dept",
         "phishing", "under-investigation", "Ayesha Khan",
         "Twelve staff in the Finance Department received emails pretending to be "
         "from the CFO asking for urgent wire transfers. Two employees clicked the "
         "link and entered their credentials on a cloned login page. The mail "
         "headers, the cloned page and the victims' workstations are being examined "
         "to find where the credentials were sent and whether any mailbox rules "
         "were created.", "2026-11-02", None, "ayesha@student.uol.edu.pk"),
        ("FR-2026-002", "Ransomware Incident — Library File Server",
         "ransomware", "analysis", "Bilal Ahmed",
         "The library file server was encrypted overnight by ransomware. A ransom "
         "note demands payment in cryptocurrency. Backups from the previous week "
         "exist but may also be affected. The disk image and memory dump are in the "
         "lab to identify the ransomware family, find the entry point and check "
         "whether the decryption key can be recovered without paying.",
         "2026-11-09", None, "bilal@student.uol.edu.pk"),
        ("FR-2026-003", "Suspected Insider Data Theft",
         "data-theft", "open", "Hira Fatima",
         "A departing employee in the HR office is suspected of copying staff "
         "records and salary data to a personal USB drive in their last week. "
         "Access logs show large downloads outside working hours. The workstation "
         "image and the USB drive found in the desk drawer are being preserved for "
         "examination.", "2026-11-16", None, "hira@student.uol.edu.pk"),
        ("FR-2026-004", "Seized Mobile Device — Exam Cheating Ring",
         "mobile-device", "under-investigation", "Danish Ali",
         "A mobile phone was seized from a student during a final exam. The phone "
         "is suspected of receiving leaked exam questions through a messaging app "
         "minutes before the paper started. The device is in the lab for a full "
         "mobile forensic extraction: messages, deleted chats and call records.",
         "2026-11-20", None, "danish@student.uol.edu.pk"),
        ("FR-2026-005", "Online Financial Fraud — Fake Fee Collection",
         "financial-fraud", "awaiting-court", "Ayesha Khan",
         "A fake social-media page collected 'admission fees' from applicants, "
         "posing as the university admissions office. Over 40 victims paid into a "
         "mobile wallet. The case file, transaction records and the suspect's "
         "laptop are ready: the forensic report has been submitted and the case is "
         "waiting for its court date.", "2026-10-12", None, "ayesha@student.uol.edu.pk"),
        ("FR-2026-006", "Unauthorised Access to Student Records Server",
         "unauthorised-access", "open", "Bilal Ahmed",
         "The student records server logged logins from an unknown IP address at "
         "3 a.m. for three nights in a row. No data is confirmed stolen yet, but "
         "the attacker viewed record pages they had no permission for. Server logs "
         "and a network capture are held as evidence while the entry point is "
         "traced.", "2026-11-25", None, "bilal@student.uol.edu.pk"),
        ("FR-2026-007", "USB Drive Found in University Parking Lot",
         "other", "closed", "Hira Fatima",
         "A USB drive labelled 'CONFIDENTIAL' was found in the parking lot and "
         "handed to security. The drive was imaged and examined in the lab: it "
         "contained only old lecture slides and a family photo album. No malware "
         "and no sensitive data were found, the owner was traced and the drive was "
         "returned. Case closed.", "2026-10-05", "2026-10-28", "hira@student.uol.edu.pk"),
    ]
    for (number, title, ctype, status, lead, desc, opened, closed, email) in cases:
        db.execute(
            "INSERT INTO cases (case_number, title, type, status, lead_investigator, "
            "description, opened_date, closed_date, created_by) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (number, title, ctype, status, lead, desc, opened, closed, user_id[email]),
        )
    db.commit()
    case_id = {row[1]: row[0] for row in db.execute("SELECT id, case_number FROM cases")}

    # (case_number, evidence_id, type, description, hash, algorithm,
    #  storage, status, collected_by, collected_date)
    evidence = [
        ("FR-2026-001", "EV-0001", "email",
         "Phishing email (EML export) sent to 12 Finance staff, spoofed CFO address",
         "9f2c41a7e8b64d20c7a13f95b6e08d2a41c5f7e03a9b8d6c2e1f405a7b8c9d1", "SHA-256",
         "Evidence Locker A — Shelf 2, sealed bag F-101", "in-analysis",
         "Ayesha Khan", "2026-11-02"),
        ("FR-2026-001", "EV-0002", "disk-image",
         "Forensic image (E01) of victim workstation FIN-WS-04, 512 GB SSD",
         "4d8e1b3a9c027f5a6b1e9842d7c0a3f5e6b7d8c9a0f1e2d3c4b5a69788796a5", "SHA-256",
         "Evidence Locker A — Shelf 2, drive bay 4", "in-analysis",
         "Ayesha Khan", "2026-11-03"),
        ("FR-2026-001", "EV-0003", "log-file",
         "Mail server logs, 1–3 Nov 2026, covering the phishing delivery window",
         "77aa10c3d2e5f68901b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5", "SHA-256",
         "Digital Evidence Vault — /cases/FR-2026-001/logs/", "in-storage",
         "Bilal Ahmed", "2026-11-03"),
        ("FR-2026-002", "EV-0004", "disk-image",
         "Forensic image (E01) of encrypted library file server, 2 TB RAID array",
         "c51f8a2d9e037b4a6c8d1e2f3a4b5c6d7e8f90a1b2c3d4e5f6a7b8c9d0e1f2", "SHA-256",
         "Evidence Locker B — Shelf 1, drive bay 1", "in-analysis",
         "Bilal Ahmed", "2026-11-09"),
        ("FR-2026-002", "EV-0005", "memory-dump",
         "RAM capture (16 GB) taken from the file server before shutdown",
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8551", "SHA-256",
         "Digital Evidence Vault — /cases/FR-2026-002/memory/", "in-analysis",
         "Hira Fatima", "2026-11-09"),
        ("FR-2026-002", "EV-0006", "document",
         "Printed ransom note recovered from the server desktop (README_DECRYPT.txt)",
         "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3a7a5c8e9f0a1b2c3d4e5f6a7", "SHA-256",
         "Evidence Locker B — Shelf 1, sealed bag F-118", "in-storage",
         "Bilal Ahmed", "2026-11-10"),
        ("FR-2026-003", "EV-0007", "usb-drive",
         "32 GB USB drive found in the suspect's desk drawer, brand Kingston",
         "5d41402abc4b2a76b9719d911017c592e4b8b5e6f7a8b9c0d1e2f3a4b5c6d7e8", "SHA-256",
         "Evidence Locker A — Shelf 4, sealed bag F-122", "in-storage",
         "Hira Fatima", "2026-11-16"),
        ("FR-2026-003", "EV-0008", "disk-image",
         "Forensic image (E01) of the suspect's HR workstation, 256 GB SSD",
         "6f1e2d3c4b5a69788796a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5", "SHA-256",
         "Evidence Locker A — Shelf 4, drive bay 2", "in-analysis",
         "Hira Fatima", "2026-11-17"),
        ("FR-2026-003", "EV-0009", "log-file",
         "File-access and download logs for the suspect's account, Oct–Nov 2026",
         "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80", "SHA-256",
         "Digital Evidence Vault — /cases/FR-2026-003/logs/", "in-storage",
         "Danish Ali", "2026-11-17"),
        ("FR-2026-004", "EV-0010", "mobile-device",
         "Seized Samsung Galaxy A34, black, IMEI 352099001234567, PIN-locked",
         "8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4", "SHA-256",
         "Evidence Locker C — Faraday bag F-130, Shelf 1", "in-analysis",
         "Danish Ali", "2026-11-20"),
        ("FR-2026-004", "EV-0011", "network-capture",
         "Wi-Fi capture (PCAP) from the exam hall access point, exam morning",
         "3f4a5b6c7d8e9f00112233445566778899aabbccddeeff001122334455667788", "SHA-256",
         "Digital Evidence Vault — /cases/FR-2026-004/network/", "in-storage",
         "Danish Ali", "2026-11-21"),
        ("FR-2026-005", "EV-0012", "disk-image",
         "Forensic image (E01) of the suspect's laptop, 1 TB HDD",
         "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d", "SHA-256",
         "Evidence Locker B — Shelf 3, drive bay 5", "in-storage",
         "Ayesha Khan", "2026-10-13"),
        ("FR-2026-005", "EV-0013", "document",
         "Printed mobile-wallet transaction statements, 41 victim payments",
         "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8", "SHA-256",
         "Evidence Locker B — Shelf 3, file box F-140", "in-storage",
         "Ayesha Khan", "2026-10-14"),
        ("FR-2026-005", "EV-0014", "email",
         "Screenshots and exports of the fake admissions page and its messages",
         "f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a", "SHA-256",
         "Digital Evidence Vault — /cases/FR-2026-005/social/", "in-storage",
         "Bilal Ahmed", "2026-10-15"),
        ("FR-2026-006", "EV-0015", "log-file",
         "Student records server auth logs, 22–25 Nov 2026 (unknown IP logins)",
         "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f", "SHA-256",
         "Digital Evidence Vault — /cases/FR-2026-006/logs/", "in-analysis",
         "Bilal Ahmed", "2026-11-25"),
        ("FR-2026-006", "EV-0016", "network-capture",
         "Firewall PCAP covering the three nights of unauthorised logins",
         "c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7", "SHA-256",
         "Digital Evidence Vault — /cases/FR-2026-006/network/", "in-analysis",
         "Hira Fatima", "2026-11-26"),
        ("FR-2026-006", "EV-0017", "disk-image",
         "Forensic image (E01) of the student records server, 500 GB SSD",
         "e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809", "SHA-256",
         "Evidence Locker C — Shelf 2, drive bay 3", "collected",
         "Bilal Ahmed", "2026-11-27"),
        ("FR-2026-007", "EV-0018", "usb-drive",
         "16 GB USB drive found in the parking lot, labelled 'CONFIDENTIAL'",
         "7a8b9c0d1e2f3a4b5c6d7e8f90a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f", "SHA-256",
         "Evidence Locker A — Shelf 5, sealed bag F-150", "returned",
         "Hira Fatima", "2026-10-05"),
        ("FR-2026-007", "EV-0019", "disk-image",
         "Forensic image (E01) of the found USB drive, made before examination",
         "9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a", "SHA-256",
         "Digital Evidence Vault — /cases/FR-2026-007/images/", "in-storage",
         "Hira Fatima", "2026-10-06"),
    ]
    for (cnum, evid, etype, desc, h, alg, storage, status, by, date) in evidence:
        db.execute(
            "INSERT INTO evidence (case_id, evidence_id, type, description, hash_value, "
            "md5_hash, hash_algorithm, storage_location, status, collected_by, collected_date) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (case_id[cnum], evid, etype, desc, h,
             hashlib.md5(h.encode()).hexdigest(), alg, storage, status, by, date),
        )
    db.commit()
    ev_id = {row[1]: row[0] for row in db.execute("SELECT id, evidence_id FROM evidence")}

    # Chain of custody: (evidence_id, handler, action, note, logged_at)
    custody = [
        ("EV-0001", "Ayesha Khan", "collected",
         "Seized from the Finance mail server export; hash verified on intake.",
         "2026-11-02 10:15:00"),
        ("EV-0001", "Ayesha Khan", "transferred",
         "Handed to Hira Fatima in the lab for header analysis.", "2026-11-04 09:00:00"),
        ("EV-0001", "Hira Fatima", "checked-in",
         "Received in lab, seal intact, hash re-verified — matches intake hash.",
         "2026-11-04 09:20:00"),
        ("EV-0002", "Ayesha Khan", "collected",
         "Workstation FIN-WS-04 imaged on site with write blocker.", "2026-11-03 14:40:00"),
        ("EV-0002", "Ayesha Khan", "sealed",
         "Original SSD sealed in evidence bag F-102; image copy sent to lab.",
         "2026-11-03 15:05:00"),
        ("EV-0002", "Bilal Ahmed", "checked-out",
         "Image checked out for malware scan.", "2026-11-10 11:00:00"),
        ("EV-0003", "Bilal Ahmed", "collected",
         "Logs exported from the mail server and hashed.", "2026-11-03 16:30:00"),
        ("EV-0004", "Bilal Ahmed", "collected",
         "Server powered down safely, drives removed and imaged.", "2026-11-09 08:30:00"),
        ("EV-0004", "Bilal Ahmed", "transferred",
         "Image handed to Hira Fatima for ransomware family identification.",
         "2026-11-11 10:00:00"),
        ("EV-0004", "Hira Fatima", "checked-in",
         "Image received; hash matches the intake record.", "2026-11-11 10:25:00"),
        ("EV-0005", "Hira Fatima", "collected",
         "Live RAM capture taken before the server was shut down.", "2026-11-09 08:15:00"),
        ("EV-0005", "Hira Fatima", "analysed",
         "Memory analysed — ransomware process and injected code found.",
         "2026-11-14 13:00:00"),
        ("EV-0006", "Bilal Ahmed", "collected",
         "Ransom note printed and bagged from the server desktop.", "2026-11-10 09:45:00"),
        ("EV-0007", "Hira Fatima", "collected",
         "USB drive found in the suspect's desk drawer, bagged on site.",
         "2026-11-16 12:10:00"),
        ("EV-0007", "Hira Fatima", "sealed",
         "Drive sealed in bag F-122 and stored in Locker A.", "2026-11-16 12:40:00"),
        ("EV-0008", "Hira Fatima", "collected",
         "Workstation imaged with write blocker; original drive sealed.",
         "2026-11-17 15:20:00"),
        ("EV-0008", "Danish Ali", "checked-out",
         "Image checked out for timeline reconstruction.", "2026-11-24 10:00:00"),
        ("EV-0009", "Danish Ali", "collected",
         "Access logs exported from the HR system and hashed.", "2026-11-17 16:00:00"),
        ("EV-0010", "Danish Ali", "collected",
         "Phone seized during the exam, switched to flight mode, placed in Faraday bag.",
         "2026-11-20 11:30:00"),
        ("EV-0010", "Danish Ali", "transferred",
         "Handed to the mobile forensics workstation.", "2026-11-21 09:00:00"),
        ("EV-0010", "Hira Fatima", "checked-in",
         "Device received in the mobile lab, Faraday bag seal intact.",
         "2026-11-21 09:15:00"),
        ("EV-0011", "Danish Ali", "collected",
         "PCAP exported from the exam hall access point.", "2026-11-21 12:00:00"),
        ("EV-0012", "Ayesha Khan", "collected",
         "Suspect laptop seized under warrant and imaged.", "2026-10-13 10:00:00"),
        ("EV-0012", "Ayesha Khan", "transferred",
         "Image sent to the lab for examination.", "2026-10-15 09:30:00"),
        ("EV-0012", "Hira Fatima", "checked-in",
         "Image verified against intake hash.", "2026-10-15 10:00:00"),
        ("EV-0013", "Ayesha Khan", "collected",
         "Wallet statements printed from the payment provider portal.",
         "2026-10-14 11:00:00"),
        ("EV-0014", "Bilal Ahmed", "collected",
         "Fake page captured and exported with screenshots.", "2026-10-15 14:20:00"),
        ("EV-0015", "Bilal Ahmed", "collected",
         "Auth logs exported from the records server.", "2026-11-25 09:00:00"),
        ("EV-0015", "Hira Fatima", "checked-out",
         "Logs checked out to trace the unknown IP.", "2026-11-28 10:30:00"),
        ("EV-0016", "Hira Fatima", "collected",
         "Firewall capture exported for the three nights in question.",
         "2026-11-26 11:00:00"),
        ("EV-0017", "Bilal Ahmed", "collected",
         "Records server imaged after the logs were secured.", "2026-11-27 13:45:00"),
        ("EV-0018", "Hira Fatima", "collected",
         "USB drive found in the parking lot, handed in by security.", "2026-10-05 09:20:00"),
        ("EV-0018", "Hira Fatima", "returned",
         "Owner traced; drive returned against a signed receipt.", "2026-10-28 11:00:00"),
        ("EV-0019", "Hira Fatima", "collected",
         "Forensic image of the found drive made before examination.", "2026-10-06 10:00:00"),
    ]
    for evid, handler, action, note, logged in custody:
        db.execute(
            "INSERT INTO custody_log (evidence_id, handler, action, note, logged_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (ev_id[evid], handler, action, note, logged),
        )
    db.commit()

    # Analysis requests: (case_number, evidence_id or None, requested_by,
    #  analysis_type, description, status, result, requested_at, completed_at)
    analyses = [
        ("FR-2026-001", "EV-0001", "Ayesha Khan", "email-header-analysis",
         "Trace the true sender: check SPF/DKIM, Received headers and the link domain.",
         "completed",
         "Headers show the mail came from a compromised server in another country, "
         "not the university mail system. The link domain was registered 2 days "
         "before the attack with stolen card details. Two mailbox rules were found "
         "forwarding finance mail to an external address — rules now removed.",
         "2026-11-04 09:30:00", "2026-11-08 16:00:00"),
        ("FR-2026-001", "EV-0002", "Ayesha Khan", "malware-analysis",
         "Check the workstation image for the payload the phishing link dropped.",
         "in-progress",
         None, "2026-11-10 10:00:00", None),
        ("FR-2026-002", "EV-0004", "Bilal Ahmed", "disk-forensics",
         "Identify the ransomware family from the encrypted files and the note.",
         "completed",
         "Ransomware identified as a LockBit-style variant. The entry point was an "
         "unpatched remote-desktop port. No free decryptor exists for this variant; "
         "recovery will use the 2 Nov backup after it is scanned clean.",
         "2026-11-11 11:00:00", "2026-11-15 15:30:00"),
        ("FR-2026-002", "EV-0005", "Hira Fatima", "memory-forensics",
         "Find the ransomware process and any encryption keys still in memory.",
         "completed",
         "Memory analysis found the ransomware process, its injected code and the "
         "command-and-control address it contacted. No usable decryption key was "
         "left in memory — the key was wiped before the process exited.",
         "2026-11-12 09:00:00", "2026-11-14 13:45:00"),
        ("FR-2026-003", "EV-0008", "Hira Fatima", "timeline-reconstruction",
         "Rebuild the suspect's activity in their final week: file opens, copies, USB use.",
         "in-progress",
         None, "2026-11-24 10:15:00", None),
        ("FR-2026-003", "EV-0007", "Hira Fatima", "disk-forensics",
         "Recover deleted files from the USB drive and list what was copied to it.",
         "pending",
         None, "2026-11-26 09:00:00", None),
        ("FR-2026-004", "EV-0010", "Danish Ali", "mobile-forensics",
         "Full extraction: messages, deleted chats, call records and photos.",
         "in-progress",
         None, "2026-11-21 09:30:00", None),
        ("FR-2026-006", "EV-0015", "Bilal Ahmed", "network-analysis",
         "Trace the unknown IP: where it came from and what pages it viewed.",
         "pending",
         None, "2026-11-28 11:00:00", None),
        ("FR-2026-007", "EV-0019", "Hira Fatima", "disk-forensics",
         "Examine the found USB image for malware or sensitive files.",
         "completed",
         "Image contains only old lecture slides and a family photo album. No "
         "malware, no hidden partitions, no sensitive data. Safe to return.",
         "2026-10-06 10:30:00", "2026-10-07 12:00:00"),
    ]
    for (cnum, evid, by, atype, desc, status, result, req, done) in analyses:
        db.execute(
            "INSERT INTO analysis_requests (case_id, evidence_id, requested_by, "
            "analysis_type, description, status, result, requested_at, completed_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (case_id[cnum], ev_id[evid] if evid else None, by, atype, desc,
             status, result, req, done),
        )
    db.commit()
    db.close()
    print("Seeded: 5 users (1 admin), 7 cases, 19 evidence items, "
          "34 custody entries, 9 analysis requests.")
    print("Admin login: admin@forensics.local / admin123")
    print("Demo logins: ayesha@ / bilal@ / hira@ / danish@student.uol.edu.pk / student123")


if __name__ == "__main__":
    seed()
