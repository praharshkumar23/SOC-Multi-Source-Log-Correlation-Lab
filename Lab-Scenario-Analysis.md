# 🧪 Lab Scenario Analysis

This document outlines the **correlated security events** across multiple log sources:

- `access.log`
- `auth.log`
- `firewall.log`
- `app_error.log`

The goal is to **reconstruct real-world SOC attack scenarios** by pivoting across logs using **IP addresses and timestamps**.

---

## ✅ Scenario 1: Successful User Login and Activity

**User:** admin  
**IP Address:** 192.168.1.4  

### Firewall Log (`firewall.log`)
Dec 30 10:01:10 → ALLOW TCP 443 from 192.168.1.4

User accesses the web application over HTTPS.

### Access Log (`access.log`)
10:01:15 → POST /login → 200 OK

Login form submitted successfully.

### Authentication Log (`auth.log`)
10:01:15 → sshd ACCEPTED password for admin from 192.168.1.4

SSH login success confirmed.

### Post-Login Activity
10:06:00 → POST /cart/add → 200
10:13:00 → POST /logout → 200


🟢 **Conclusion:** Legitimate user behavior (normal shopping flow).

---

## ⚠️ Scenario 2: Internal Server Error (False Positive)

**User IP:** 192.168.1.1  
**Time:** ~10:07:30  

### Access Log
GET /api/v1/user/123 → 500 Internal Server Error


### Application Error Log (`app_error.log`)
WARN → Endpoint deprecated
ERROR → Java NullPointerException


🟡 **Conclusion:**  
Application bug, **not a security incident**.  
📩 Action: Forward to development team.

---

## 🚨 Scenario 3: Blocked Brute-Force Attack

**Attacker IP:** 10.0.0.6  
**Target:** admin account  

### Web Reconnaissance (`access.log`)
/wp-login.php
/administrator/index.php
/old-admin/login.aspx
→ HTTP 404


### SSH Brute Force (`auth.log`)
10:15:10–10:15:27 → Failed password for admin ×12


### Firewall Response (`firewall.log`)
10:15:20 → UFW REJECT port 22 (SSH)
10:41:00 → SSH blocked again


🔴 **Conclusion:**  
Confirmed brute-force attack.  
🛡️ Automatically blocked by fail2ban.

**MITRE ATT&CK:** `T1110 – Brute Force`

---

## 🚨 Scenario 4: Unauthorized Admin Access Attempt

**Attacker IP:** 10.0.0.5  
**Target:** /admin/dashboard  

### Firewall Log
10:03:30 → BLOCK SSH port 22


### Access Log
GET /admin/dashboard → 403 Forbidden


### Authentication Log
10:05:30 → Failed SSH login as "visitor"


🔴 **Conclusion:**  
Unauthorized admin access attempt.  
🚫 IP blocked.

**MITRE ATT&CK:** `TA0007 – Discovery`

---

## 📌 SOC Takeaways

- Correlated **4 log sources** to build attack timelines
- Distinguished **real attacks vs false positives**
- Detected **recon → brute force → block** lifecycle
- Applied **MITRE ATT&CK mapping**
- Simulated **real SOC L1 investigation workflow**

---

👤 **Author:** Praharsh Kumar  
🔐 **Role:** SOC Analyst (Fresher)  
📍 Lucknow, India  
🎓 CTIGA Certified
💾 Step 4: Commit the File
Scroll down → Commit changes

Commit message (use this):

docs: add lab scenario analysis with correlated SOC events
Click Commit changes ✅

📁 FINAL REPO STRUCTURE (IDEAL)
After this, your repo should look like:

SOC-Multi-Source-Log-Correlation-Lab/
│
├── README.md
├── Lab-Scenario-Analysis.md   ✅
├── access.log
├── auth.log
├── firewall.log
└── app_error.log
\

🧠 Pro Tip (Interview Gold)
If asked:

“How do you correlate logs?”

You say:

“I start from access.log for recon, pivot to auth.log for brute force, then firewall.log for response, and validate false positives using app_error.log.”

That’s real SOC thinking 💯
