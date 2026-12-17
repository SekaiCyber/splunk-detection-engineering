# Brute Force Detection Rule for Windows Failed Logins Using Splunk SPL
 
 
---
 
## Objective
 
Build a working detection in Splunk Enterprise that:
 
- Ingests Windows Security event logs from a local machine
- Identifies repeated failed logins (Event ID 4625) against a single account
- Applies a threshold of 5 or more failures within a 5 minute window
- Runs automatically as a scheduled alert and records when it fires
 
---
 
## Tools & Environment
 
- **SIEM:** Splunk Enterprise (60 day trial)
- **Language:** Splunk Search Processing Language (SPL)
- **Data source:** Windows Security event log (local machine)
- **Environment:** Windows PC, Splunk running locally at `localhost:8000`
- **Framework reference:** MITRE ATT&CK T1110 (Brute Force)
 
---
 
## Detection Rule
 
```
index=main source="WinEventLog:Security" EventCode=4625
| eval target_user=mvindex(Account_Name, 1)
| bin _time span=5m
| stats count by _time, target_user
| where count >= 5
```
 
---
 
## Alert Configuration
 
| Setting | Value |
|---|---|
| Title | Brute Force - Multiple Failed Logins (4625) |
| Alert type | Scheduled |
| Cron schedule | `*/5 * * * *` (every 5 minutes) |
| Time range | Last 15 minutes |
| Trigger condition | Number of results is greater than 0 |
| Trigger | Once |
| Throttle | Suppress for 900 seconds |
| Trigger action | Add to Triggered Alerts |
| Severity | Medium |
 
---
 
## Explanation
 
**Why Event ID 4625?**
 
Windows records every failed logon attempt in the Security log as Event ID 4625. A single failed login is normal, for example a mistyped password, but many failures against the same account in a short time is a recognised pattern of password guessing or brute force. Detecting it is a core use case in a SOC.
 
**How the Rule Works**
 
The search starts by filtering the Security log to 4625 events only. Windows lists two account names in each of these events: the account that reported the failure, and the account that was targeted. Splunk stores both in the `Account_Name` field, so `mvindex(Account_Name, 1)` selects the second value, which is the targeted account, and saves it as `target_user`.
 
The `bin _time span=5m` command rounds each event's timestamp into a 5 minute window, and `stats count by _time, target_user` counts the failures per account per window. Finally, `where count >= 5` keeps only the accounts that crossed the threshold. This is the same threshold idea used in the Python log parser project, applied in a SIEM.
 
**Why a Threshold?**
 
Alerting on every failed login would produce constant noise and hide real activity. A threshold keeps the alert meaningful by only firing when a pattern appears. The value of 5 is a starting point for a lab and would be tuned against real baseline activity in a production environment.
 
**Why Throttling?**
 
The alert runs every 5 minutes over a 15 minute lookback, so the same failed logins could be picked up by more than one run. Throttling suppresses repeat triggers for 900 seconds after the alert fires, so one burst of failed logins produces one alert instead of several.
 
**Testing the Detection**
 
Failed logins were generated against a fake account on the local machine using Command Prompt (`net use` with a wrong password). The detection returned the fake account with a count of 6 for the 5 minute window, and the alert appeared in Triggered Alerts on its next scheduled run.
 
**MITRE ATT&CK Mapping**
 
This detection maps to **T1110 Brute Force**. The test activity, repeated wrong passwords against one account, is closest to **T1110.001 Password Guessing**.
 
---
 
## Screenshots
 
| # | Screenshot | Description |
|---|---|---|
| 1 | ![Splunk Home Page](screenshots/01-Splunk-Home-Page.PNG)| Splunk home page after installation |
| 2 | ![Splunk Home Page](screenshots/02-Local-Event-Logs-Setup.PNG)| Local Event Logs configured with Security log selected |
| 3 | ![Splunk Home Page](screenshots/03-Security-Events-In-Search.PNG) | Windows Security events searchable in Splunk |
| 4 | ![Splunk Home Page](screenshots/04-Command-Prompt-Failed-Attempts.PNG) | Command Prompt showing the failed login test |
| 5 | ![Splunk Home Page](screenshots/05-4625-Events-In-Splunk.PNG) | Event ID 4625 events found in Splunk |
| 6a | ![Splunk Home Page](screenshots/06a-Final-Detection-Query-And-Results.PNG) | Final detection query returning the targeted account with a count of 6 |
| 6b | ![Splunk Home Page](screenshots/06b-Final-Detection-Query-And-Results.PNG) | Final detection query returning the targeted account with a count of 6 |
| 7 |![Splunk Home Page](screenshots/07-Alert-Configuration.PNG) | Alert configuration including throttle settings |
| 8 | ![Splunk Home Page](screenshots/08-Triggered-Alerts-Page.PNG) | Triggered Alerts page showing the alert fired |


---
 
## Improvement Ideas
 
- **Per-account throttling** - Switch the trigger to "For each result" and suppress by `target_user`, so an attack on a second account is not hidden by an alert on the first
- **Add the source IP** - Include the source network address in the results so an analyst can see where the failed logins came from
- **Detect a successful login after failures** - Correlate Event ID 4624 (successful logon) following multiple 4625 events, which can indicate a successful brute force
- **Tune the threshold** - Review normal failed login volume and adjust the threshold to reduce false positives
- **Send an email alert** - Add an email action so the alert notifies an analyst rather than only appearing in Triggered Alerts
 
---
 
## Notes
 
- Everything in this project ran locally on a personal machine using logs from that machine only
- The failed logins were generated against a fake account created for testing, not a real account
- The Splunk Enterprise trial lasts 60 days, after which the license converts to the free version and alerting is disabled. Searches continue to work
- This project is for educational purposes to practise detection engineering fundamentals
- All screenshots have been reviewed to remove personal identifying information such as the computer name
