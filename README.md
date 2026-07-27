## SFMT v1.0 - Secure File Monitoring Tool
A **Rule-Based Secure File Monitoring Tool** developed in *Python* that monitors one or more folders in real time, analyzes file events, calculates risk scores, classifies severity, generates alerts, log activities, and quarantines highly suspicious files,

## Features
- Real-time file monitoring
- Monitor one or multiple folders
- SHA256 file hashing
- File integrity monitoring
- Rule-based detection engine
- Risk score calculation
- Severity classification
- Activity logging
- Alert logging
- Quarantine suspicious files
- Modular architecture
- Easy to extend

## Architecture 

                        main.py
                           |
                        monitor.py
                           |
                        analyzer.py
                    ________|_______
                    |              |
                hashing.py  integrity.py
                                |
                            rules.py
                        ________|_______
                        |              |
                  logger.py        alerts.py
                (activity.log)  _______|______
                                |            |
                            logger.py    quarantine.py
                            (alert.log)      |
                                         logger.py
                                         (quarantine.log)

## Working Methodology
*main.py->* entry point, user se folder leta hai
*monitor.py->* event capture karke analyzer.py tk forward karta hai
*analyzer.py->* khud analyze nhi karta, baki modules ko co-ordinate karta hai, Jaise-
*hashing.py->* file ka hash generate karta hai
*integrity.py->* previous hash se compare karta hai
*rules.py->* extension, size, severity ke according risk score karta hai, Agar severity safe nhi hoti hai, toh
*alerts.py->* user ko worn karta hai and puchta hai ki quarantine karna hai ya nhi
*quarantine.py->* suspicious file ko safe folder me move karta hai and duplicates bhi handle karta hai
*logger.py->* sabhi activities and alerts ko log files me record karta hai, So that future me audit ya investigation easy rahe.

Is tarah har file ki responsibility single and clear hai, jisse maintenance and future improvements zyada easy ho jate hain.

## Rule Engine
- Executable Extension
- Double Extension
- Suspicious Extension
- Random Filename
- Long Filename
- Suspicious Keyword
- Hidden File
- Executable in Sensitive Folder
- Zero-byte Executable
- File Integrity Changed

## Requirements
- Python 3
- watchdog
- colorama
Install dependensies:

```bash
pip install watchdog colorama
```

## Running the Tool
Run:

```bash
python main.py
```
The tool will ask for one or more folders to monitor.

Example:

*Folder Path:*
C:\Users\User\Downloads

Monitor another folder? (y/n): y

*Folder Path:*
D:\Projects

Monitor another folder? (y/n): n
```
The monitoring process starts immediately.
```

## Example Alert
```
========== SECURITY ALERT ==========

Severity : Highly Suspicious
Risk     : 70
Event    : Created
File     : C:\Users\User\Downloads\invoice.pdf.exe
Rules    : Executable Extension, Double Extension

====================================
```

## Quarantine
Files classified as:

- Highly suspicious
- Critical

are automatically moved to the **quarantine**  folder.

## Technologies
- Python
- watchdog
- colorama
- hashlib
- pathlib
- json
- shutil

## Author
Developed by **Shruti** as a cybersecurity learning project to understand:
- File System Monitoring
- File Integrity Monitoring(FIM)
- Rule-Based Detection
- Incident Detection
- Security Automation

## License
This project is intended for educational and learning purposes.
