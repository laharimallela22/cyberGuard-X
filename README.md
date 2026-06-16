# 🛡️ CyberGuard X — Cybersecurity Interview Assessment Portal

A premium cybersecurity interview portal with a real Security Operations Center (SOC) Command Center dashboard. Built with Flask + SQLite.

---

## 📋 Overview

CyberGuard X is a security assessment platform that tests candidates' ability to authenticate within 10 attempts. Features a professional SOC dashboard with live threat feeds, incident response, vulnerability management, digital forensics, and dynamic candidate scoring.

---

## ✨ Features

### Authentication System
- Werkzeug PBKDF2 password hashing (never stores plaintext)
- **10 attempts per browser session** — survives page refresh, tab switching, navigation
- Only resets when browser is completely closed and reopened
- No permanent account lock in database — SQLite used only for logs
- Custom animated modals (no browser alerts)

### SOC Dashboard
- Security Health overview cards with animated counters
- Live Threat Feed (auto-updates every 3.5s)
- Incident Response Center with severity ratings
- Vulnerability Management table (CVE entries)
- Digital Forensics Panel (real session data)
- Global Threat Intelligence Feed (6 countries)
- Threat Intelligence Center (threat scores & recommendations)
- Security Logs (live terminal-style viewer)
- Security Analytics (Chart.js)
- Candidate Security Report (dynamic scoring)
- System Monitoring (CPU/RAM/Network/Health)
- CyberBot Assistant (9 cybersecurity topics with typing effect)
- Toast notifications

### Visual Effects
- Matrix rain (neon green, cyan, electric blue)
- Animated cyber grid
- 30+ floating neon particles
- CRT scanline overlay
- Glassmorphism cards
- 3D hover effects
- Cyberpunk loading screen
- Lockdown page with glitch text and red siren

---

## 🛠️ Tech Stack

| Component | Technology |
|-----------|-----------|
| Frontend | HTML5, CSS3, Vanilla JavaScript |
| Backend | Python Flask |
| Database | SQLite3 (logs & reports only) |
| Auth | Werkzeug password hashing |
| Charts | Chart.js CDN |
| Icons | Font Awesome 6.5 CDN |

---

## 🔑 Default Credentials

| Field | Value |
|-------|-------|
| Username | `security_admin` |
| Password | `X#7m$K2!` |

---

## ⚡ Authentication Logic

- Candidate gets **10 login attempts per browser session**
- Refreshing, minimizing, switching tabs — attempts remain
- Only closing browser completely resets to 10
- After 10 failures: lockdown screen shown
- After success: redirect to SOC Dashboard with report

---

## 🚀 Run the Application

```bash
pip install -r requirements.txt
python app.py
```

**Access locally:** http://localhost:5000

**Access from network:** http://YOUR_IP:5000

### Finding Your IP
- Windows: `ipconfig` → IPv4 Address
- Linux/Mac: `hostname -I`

---

## 📁 Project Structure

```
├── app.py                  # Flask backend
├── requirements.txt        # Dependencies
├── README.md              # This file
├── cyberguard.db          # SQLite (auto-created)
├── templates/
│   ├── login.html         # Login page
│   ├── dashboard.html     # SOC Dashboard
│   └── lockdown.html      # Lockdown page
└── static/
    ├── css/style.css      # Full theme
    └── js/script.js       # All interactions
```

---

## 📊 Candidate Scoring

| Attempts | Risk | Score | Classification |
|----------|------|-------|----------------|
| 0 | LOW | 100% | Elite Defender |
| 1-3 | LOW | 79-93% | Advanced Security Analyst |
| 4-6 | MEDIUM | 58-72% | Intermediate Analyst |
| 7-9 | HIGH | 37-51% | Needs Improvement |
| 10 | LOCKDOWN | — | FAILED |

---

## 🔒 Cybersecurity Concepts

- Password hashing (PBKDF2)
- Brute force protection (session-based lockout)
- Session management
- Audit logging
- Digital forensics (IP/browser/OS tracking)
- Risk assessment & scoring
- Incident response simulation
- Vulnerability management
- Threat intelligence
- Defense in depth

---

## 📜 License

Educational and interview assessment purposes.
