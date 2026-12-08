/**
 * Kill Chain Counter - Complete MITRE ATT&CK Enterprise Mitigations (mitigations.js)
 * All 44 Enterprise Mitigations (M1013 - M1060) with beginner plain-English hints
 */

window.MITRE_MITIGATIONS = [
  {
    id: 'M1013',
    name: 'Application Developer Guidance',
    plainLabel: 'Fix App Code & Input Validation',
    apCost: 2,
    cardType: 'patch',
    icon: 'code',
    summary: 'Enforce secure coding standards, input validation, and parameterized queries in custom apps.',
    explanation: 'Secure coding practices eliminate injection, unsafe deserialization, and logic flaws at the source.'
  },
  {
    id: 'M1015',
    name: 'Active Directory Configuration',
    plainLabel: 'Harden AD Trusts & LDAP Binds',
    apCost: 2,
    cardType: 'auth',
    icon: 'users',
    summary: 'Harden directory trusts, disable anonymous LDAP binds, and restrict Kerberos delegation.',
    explanation: 'Hardening Active Directory and LDAP prevents domain enumeration, Kerberoasting, and trust abuse.'
  },
  {
    id: 'M1016',
    name: 'Vulnerability Scanning',
    plainLabel: 'Run Authenticated Patch Scan',
    apCost: 1,
    cardType: 'audit',
    icon: 'search',
    summary: 'Run authenticated vulnerability checks to verify true exposure before blind patching.',
    explanation: 'Authenticated scanning confirms package patch levels rather than relying solely on noisy banners.'
  },
  {
    id: 'M1017',
    name: 'User Training',
    plainLabel: 'Train Staff Against Phishing',
    apCost: 1,
    cardType: 'auth',
    icon: 'users',
    summary: 'Train staff and students to recognize social engineering, fake OAuth prompts, and rogue attachments.',
    explanation: 'Security awareness reduces human-triggered phishing, malicious macro, and consent-grant incidents.'
  },
  {
    id: 'M1018',
    name: 'User Account Management',
    plainLabel: 'Disable Stale Accounts & Keys',
    apCost: 1,
    cardType: 'auth',
    icon: 'users',
    summary: 'Disable dormant accounts, rotate leaked service tokens, and purge unauthorized SSH keys.',
    explanation: 'Lifecycle hygiene cuts off stale contractor logins, exposed API tokens, and unauthorized shadow accounts.'
  },
  {
    id: 'M1019',
    name: 'Threat Intelligence Program',
    plainLabel: 'Match External IOC Threat Feeds',
    apCost: 1,
    cardType: 'audit',
    icon: 'search',
    summary: 'Correlate alerts with known adversary IOCs, C2 infrastructure feeds, and campaign TTPs.',
    explanation: 'Threat intelligence enrichment distinguishes targeted intrusion campaigns from routine background noise.'
  },
  {
    id: 'M1020',
    name: 'SSL/TLS Inspection',
    plainLabel: 'Inspect Encrypted HTTPS Traffic',
    apCost: 2,
    cardType: 'network',
    icon: 'lock',
    summary: 'Inspect encrypted egress proxies for hidden C2 beacons and covert HTTPS exfiltration.',
    explanation: 'TLS inspection exposes malicious payloads and covert C2 tunnels hiding inside encrypted outbound traffic.'
  },
  {
    id: 'M1021',
    name: 'Restrict Web-Based Content',
    plainLabel: 'Block Risky Sites & Cloud Uploads',
    apCost: 1,
    cardType: 'network',
    icon: 'firewall',
    summary: 'Block high-risk web categories, malicious script origins, and unauthorized cloud upload portals.',
    explanation: 'Content filtering blocks watering-hole scripts, drive-by downloads, and unauthorized web-based exfiltration.'
  },
  {
    id: 'M1022',
    name: 'Restrict File and Directory Permissions',
    plainLabel: 'Lock File & Folder Permissions',
    apCost: 1,
    cardType: 'host',
    icon: 'fileLock',
    summary: 'Lock sensitive configs and web directories (chmod 600/640) so unprivileged users cannot alter them.',
    explanation: 'Strict POSIX and NTFS permissions stop local tampering with startup files, secrets, and sensitive paths.'
  },
  {
    id: 'M1024',
    name: 'Restrict Registry Permissions',
    plainLabel: 'Lock Windows Startup Registry',
    apCost: 1,
    cardType: 'host',
    icon: 'fileLock',
    summary: 'Lock autorun and service registry hives against non-admin modifications.',
    explanation: 'Protecting registry ACLs prevents unprivileged persistence via Run keys or service image paths.'
  },
  {
    id: 'M1025',
    name: 'Privileged Process Integrity',
    plainLabel: 'Protect System Memory (LSASS)',
    apCost: 2,
    cardType: 'host',
    icon: 'badge',
    summary: 'Protect high-integrity system processes (LSASS, root daemons) from unauthorized memory access.',
    explanation: 'Process integrity controls stop credential dumping and injection into privileged system daemons.'
  },
  {
    id: 'M1026',
    name: 'Privileged Account Management',
    plainLabel: 'Remove Excess Sudo & Admin Rights',
    apCost: 2,
    cardType: 'auth',
    icon: 'badge',
    summary: 'Prune wildcard sudo rules, enforce least privilege, and isolate admin credentials.',
    explanation: 'Scoping sudoers and administrative memberships blocks trivial local and domain privilege escalation.'
  },
  {
    id: 'M1027',
    name: 'Password Policies',
    plainLabel: 'Enforce Strong Passwords & Lockout',
    apCost: 1,
    cardType: 'auth',
    icon: 'key',
    summary: 'Enforce strong passphrase complexity, lockouts, and rate-limiting against brute-force guessing.',
    explanation: 'Robust password policies and throttling neutralize dictionary guessing and weak default credentials.'
  },
  {
    id: 'M1028',
    name: 'Operating System Configuration',
    plainLabel: 'Harden OS Kernel & Sysctl Flags',
    apCost: 2,
    cardType: 'host',
    icon: 'power',
    summary: 'Harden OS kernel parameters, sysctl flags, and default daemon permissions.',
    explanation: 'OS hardening closes risky defaults such as symlink races, ptrace abuse, and permissive local sockets.'
  },
  {
    id: 'M1029',
    name: 'Remote Data Storage',
    plainLabel: 'Ship Audit Logs Off-Host (SIEM)',
    apCost: 1,
    cardType: 'audit',
    icon: 'report',
    summary: 'Ship tamper-evident audit logs off-host to central SIEM storage and file incident reports.',
    explanation: 'Remote log storage preserves forensic integrity even if an intruder truncates local host logs.'
  },
  {
    id: 'M1030',
    name: 'Network Segmentation',
    plainLabel: 'Isolate Subnets via VLANs',
    apCost: 2,
    cardType: 'network',
    icon: 'vlan',
    summary: 'Isolate student sandboxes and core databases across separate VLANs to block lateral pivoting.',
    explanation: 'Subnet segmentation traps compromised hosts and blocks east-west SMB/SSH/RDP lateral movement.'
  },
  {
    id: 'M1031',
    name: 'Network Intrusion Prevention',
    plainLabel: 'Block Attack Signatures via IPS',
    apCost: 2,
    cardType: 'network',
    icon: 'firewall',
    summary: 'Deploy inline IPS signatures to drop known exploit payloads and active C2 traffic.',
    explanation: 'Inline IPS blocks recognized exploit signatures, shellcode transfers, and command-and-control beacons.'
  },
  {
    id: 'M1032',
    name: 'Multi-factor Authentication',
    plainLabel: 'Require MFA on Interactive Logins',
    apCost: 1,
    cardType: 'auth',
    icon: 'key',
    summary: 'Require phishing-resistant MFA on all interactive portals, VPNs, and admin sessions.',
    explanation: 'MFA stops attackers from reusing stolen or guessed passwords on interactive login endpoints.'
  },
  {
    id: 'M1033',
    name: 'Limit Software Installation',
    plainLabel: 'Block Unapproved App Installs',
    apCost: 2,
    cardType: 'host',
    icon: 'power',
    summary: 'Block unauthorized package installs, rogue browser add-ons, and unapproved admin tools.',
    explanation: 'Installation restrictions prevent users and footholds from dropping unapproved binaries or extensions.'
  },
  {
    id: 'M1034',
    name: 'Limit Hardware Installation',
    plainLabel: 'Disable Unknown USB Drives',
    apCost: 2,
    cardType: 'host',
    icon: 'power',
    summary: 'Disable unauthorized USB storage and external peripheral execution on lab workstations.',
    explanation: 'USB and device policies stop physical payload delivery via rogue thumb drives or HID devices.'
  },
  {
    id: 'M1035',
    name: 'Limit Access to Resource Over Network',
    plainLabel: 'Restrict Ports & Admin Routes (ACL)',
    apCost: 2,
    cardType: 'network',
    icon: 'firewall',
    summary: 'Restrict admin APIs, buckets, shares, and diagnostic routes with strict ingress allowlists.',
    explanation: 'Network access limits keep internal management interfaces, containers, and buckets off the public internet.'
  },
  {
    id: 'M1036',
    name: 'Account Use Policies',
    plainLabel: 'Restrict Login Hours & IP Scope',
    apCost: 1,
    cardType: 'auth',
    icon: 'users',
    summary: 'Enforce login time windows, IP/ASN restrictions, and automatic session/token expiration.',
    explanation: 'Usage policies flag or block off-hours logins and anomalous token reuse from external cloud ASNs.'
  },
  {
    id: 'M1037',
    name: 'Filter Network Traffic',
    plainLabel: 'Filter Outbound & DNS Firewall',
    apCost: 2,
    cardType: 'network',
    icon: 'firewall',
    summary: 'Apply firewall/egress rules to block DNS zone transfers, SSRF metadata calls, and covert tunnels.',
    explanation: 'Traffic filtering drops unauthorized protocols, DNS exfiltration, and lateral port sweeps at the wire.'
  },
  {
    id: 'M1038',
    name: 'Execution Prevention',
    plainLabel: 'Block Scripts Running in /tmp',
    apCost: 2,
    cardType: 'patch',
    icon: 'code',
    summary: 'Enforce allowlisting (noexec / AppLocker) to stop unsigned scripts in /tmp or user folders.',
    explanation: 'Execution prevention blocks unauthorized binaries, cron stagers, and payloads in temporary directories.'
  },
  {
    id: 'M1039',
    name: 'Environment Variable Permissions',
    plainLabel: 'Lock PATH & LD_PRELOAD Env Vars',
    apCost: 1,
    cardType: 'host',
    icon: 'fileLock',
    summary: 'Sanitize PATH, LD_PRELOAD, and privileged environment variables across sudo and services.',
    explanation: 'Locking environment variables stops attackers from hijacking binary paths or preloading rogue libraries.'
  },
  {
    id: 'M1040',
    name: 'Behavior Prevention on Endpoint',
    plainLabel: 'Kill Suspicious Process Trees (EDR)',
    apCost: 2,
    cardType: 'patch',
    icon: 'badge',
    summary: 'Block suspicious process chains (Office spawning shells, rapid mass file encryption) via EDR.',
    explanation: 'Behavioral EDR halts ransomware encryption bursts, living-off-the-land shells, and wiper activity.'
  },
  {
    id: 'M1041',
    name: 'Encrypt Sensitive Information',
    plainLabel: 'Switch to Encrypted TLS / SSH',
    apCost: 2,
    cardType: 'network',
    icon: 'lock',
    summary: 'Migrate plaintext protocols (Telnet/HTTP/SNMPv2) to TLS 1.3, SSH, or encrypted storage.',
    explanation: 'Transport and storage encryption prevents passive packet sniffing and cleartext credential capture.'
  },
  {
    id: 'M1042',
    name: 'Disable or Remove Feature or Program',
    plainLabel: 'Turn Off Unused Ports & Scripts',
    apCost: 1,
    cardType: 'host',
    icon: 'power',
    summary: 'Shut down unneeded ports/daemons (FTP/RDP/mDNS) and remove debug scripts like phpinfo.php.',
    explanation: 'Removing unused services and diagnostic scripts permanently eliminates unnecessary attack surface.'
  },
  {
    id: 'M1043',
    name: 'Credential Access Protection',
    plainLabel: 'Move Plaintext Secrets into Vault',
    apCost: 2,
    cardType: 'auth',
    icon: 'key',
    summary: 'Isolate stored secrets, protect keychains/LSASS, and strip plaintext passwords from env files.',
    explanation: 'Credential protection keeps stored tokens and password hashes safe from harvesting tools.'
  },
  {
    id: 'M1044',
    name: 'Restrict Library Loading',
    plainLabel: 'Allow Only Signed System Libraries',
    apCost: 2,
    cardType: 'patch',
    icon: 'code',
    summary: 'Lock shared library search paths and disable unsafe DLL/SO preloading into services.',
    explanation: 'Library restrictions prevent attackers from hijacking privileged binaries via planted .so or .dll files.'
  },
  {
    id: 'M1045',
    name: 'Code Signing',
    plainLabel: 'Require Signed Scripts & Units',
    apCost: 2,
    cardType: 'patch',
    icon: 'code',
    summary: 'Require cryptographic signatures for scripts, cron tasks, macros, and systemd service units.',
    explanation: 'Code signing ensures unverified or tampered scripts and persistence units cannot execute.'
  },
  {
    id: 'M1046',
    name: 'Boot Integrity',
    plainLabel: 'Enable UEFI Secure Boot & TPM',
    apCost: 2,
    cardType: 'host',
    icon: 'badge',
    summary: 'Enable Secure Boot and TPM verification to block bootkit and kernel persistence tampering.',
    explanation: 'Boot integrity checks ensure firmware, bootloaders, and kernel modules have not been altered.'
  },
  {
    id: 'M1047',
    name: 'Audit',
    plainLabel: 'Verify Changelogs & Tickets',
    apCost: 1,
    cardType: 'audit',
    icon: 'search',
    summary: 'Cross-check scanner banners against OS backport changelogs, checksums, and change tickets.',
    explanation: 'Auditing evidence confirms backported patches and authorized scans, preventing wasted disruption.'
  },
  {
    id: 'M1048',
    name: 'Application Isolation and Sandboxing',
    plainLabel: 'Isolate Apps Inside Sandboxes',
    apCost: 2,
    cardType: 'network',
    icon: 'vlan',
    summary: 'Isolate web parsers, containers, and untrusted workloads with strict namespaces and seccomp.',
    explanation: 'Sandboxing contains RCE and SSRF exploits inside restricted containers before reaching the host.'
  },
  {
    id: 'M1049',
    name: 'Antivirus/Antimalware',
    plainLabel: 'Quarantine Malware & Web-Shells',
    apCost: 1,
    cardType: 'patch',
    icon: 'badge',
    summary: 'Quarantine known malware payloads, trojanized archives, and flagged web-shells on disk.',
    explanation: 'Antimalware detection quarantines known malicious files and stagers before execution completes.'
  },
  {
    id: 'M1050',
    name: 'Exploit Protection',
    plainLabel: 'Enable Memory Mitigations (ASLR)',
    apCost: 2,
    cardType: 'patch',
    icon: 'badge',
    summary: 'Enable ASLR, DEP, CFG, and memory hardening to break memory-corruption exploits.',
    explanation: 'Exploit mitigations disrupt shellcode execution and return-oriented memory corruption attempts.'
  },
  {
    id: 'M1051',
    name: 'Update Software',
    plainLabel: 'Install Verified Security Patch',
    apCost: 2,
    cardType: 'patch',
    icon: 'patch',
    summary: 'Deploy verified vendor patches for confirmed vulnerable packages and restart worker pools.',
    explanation: 'Applying confirmed upstream patches closes exploitable CVEs in frameworks, plugins, and services.'
  },
  {
    id: 'M1052',
    name: 'User Account Control',
    plainLabel: 'Enforce UAC Elevation Prompts',
    apCost: 1,
    cardType: 'auth',
    icon: 'badge',
    summary: 'Enforce elevation prompts and split admin tokens on workstations to block silent UAC bypass.',
    explanation: 'Strict UAC enforcement stops unprompted elevation from standard user sessions.'
  },
  {
    id: 'M1053',
    name: 'Data Backup',
    plainLabel: 'Keep Offline Immutable Backups',
    apCost: 1,
    cardType: 'audit',
    icon: 'report',
    summary: 'Maintain immutable, offline-isolated backups so ransomware or wipers cannot destroy recovery.',
    explanation: 'Immutable off-host backups neutralize destructive wiper and ransomware impact.'
  },
  {
    id: 'M1054',
    name: 'Software Configuration',
    plainLabel: 'Harden App & Mail Config Flags',
    apCost: 1,
    cardType: 'host',
    icon: 'fileLock',
    summary: 'Harden app configs: disable verbose debug traces, enforce SPF/DKIM/DMARC, and run rootless.',
    explanation: 'Hardening default software settings closes info disclosure, spoofing, and misconfigured parsers.'
  },
  {
    id: 'M1055',
    name: 'Do Not Mitigate',
    plainLabel: 'Leave Benign Traffic Untouched',
    apCost: 1,
    cardType: 'audit',
    icon: 'search',
    summary: 'Close unactionable noise where intervention causes higher operational risk than leaving it be.',
    explanation: 'Recognizing non-issues or intentional design avoids self-inflicted outages from knee-jerk blocks.'
  },
  {
    id: 'M1056',
    name: 'Pre-compromise',
    plainLabel: 'Monitor Public OSINT Exposure',
    apCost: 1,
    cardType: 'audit',
    icon: 'search',
    summary: 'Monitor external OSINT/recon exposure outside perimeter control without breaking public services.',
    explanation: 'External pre-compromise activity cannot always be blocked technically; monitor and reduce exposure.'
  },
  {
    id: 'M1057',
    name: 'Data Loss Prevention',
    plainLabel: 'Block Bulk Sensitive Data Leaks',
    apCost: 2,
    cardType: 'network',
    icon: 'lock',
    summary: 'Detect and block unauthorized bulk exfiltration of student grades, SSNs, or API secrets.',
    explanation: 'DLP inspects outbound streams and repositories to halt sensitive institutional data leaks.'
  },
  {
    id: 'M1060',
    name: 'Out-of-Band Communications Channel',
    plainLabel: 'Switch to Emergency IR Chat',
    apCost: 1,
    cardType: 'audit',
    icon: 'report',
    summary: 'Coordinate containment on an isolated emergency channel when primary chat/email is compromised.',
    explanation: 'Out-of-band IR channels prevent adversaries watching internal chat from anticipating defender moves.'
  }
];
