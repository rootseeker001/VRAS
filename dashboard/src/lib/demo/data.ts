/**
 * Sample data for the public /demo. Everything here is invented for illustration: the machines, the
 * people, the numbers. The CVE ids are real public vulnerabilities, but which machine has which package is made up.
 * Nothing is read from or written to a real account. Times are relative to "now", so the demo always looks fresh.
 */
import type {
  Action,
  ActionsResponse,
  DashboardSummary,
  ExploitWatchItem,
  Group,
  Guide,
  Hardware,
  InstallSource,
  Job,
  Lifecycle,
  Machine,
  MachineUpdates,
  MachinesResponse,
  OsFamily,
  OsType,
  PendingUpdate,
  Risk,
  RiskFilters,
  RiskStatus,
  RisksPage,
  Severity,
  TrendPoint,
} from "../types";

const MIN = 60_000;
const HOUR = 3_600_000;
const DAY = 86_400_000;

const iso = (ms: number) => new Date(ms).toISOString();
const ago = (ms: number) => iso(Date.now() - ms);
const day = (ms: number) => iso(ms).slice(0, 10);

// ------------------------------------------------------------------ the fleet

export const DEMO_ORG = {
  id: "demo-org",
  name: "Northwind Logistics (sample)",
  slug: "northwind-sample",
  plan: "beta",
  role: "admin" as const,
};

interface MachineSpec {
  id: string;
  host: string;
  os: OsType;
  osName: string;
  osVersion: string;
  families: OsFamily[];
  ip: string;
  seenMinutesAgo: number;
  groups: string[];
  lifecycle: { name: string; endsInDays: number | null };
  manager: string;
  extraUpdates: number;
  hw: {
    maker: string;
    model: string;
    cpu: string;
    cores: number;
    ramMb: number;
    disks: [string, number, number][];
    uptimeDays: number;
    reboot: boolean;
  };
}

const G_SERVERS = "demo-group-servers";
const G_WEB = "demo-group-web";
const G_WORKSTATIONS = "demo-group-workstations";

export const DEMO_GROUPS: { id: string; name: string }[] = [
  { id: G_SERVERS, name: "Core servers" },
  { id: G_WEB, name: "Web tier" },
  { id: G_WORKSTATIONS, name: "Workstations" },
];

const MACHINES: MachineSpec[] = [
  {
    id: "3f9a1c20-0000-4000-8000-000000000001",
    host: "nw-dc01",
    os: "windows",
    osName: "Windows Server 2019 Standard",
    osVersion: "10.0.17763",
    families: ["windows"],
    ip: "10.20.1.10",
    seenMinutesAgo: 6,
    groups: [G_SERVERS],
    lifecycle: { name: "Windows Server 2019", endsInDays: 739 },
    manager: "windows-update",
    extraUpdates: 1,
    hw: {
      maker: "Dell Inc.",
      model: "PowerEdge R450",
      cpu: "Intel Xeon Silver 4310",
      cores: 12,
      ramMb: 32768,
      disks: [["C:", 447, 212]],
      uptimeDays: 23,
      reboot: false,
    },
  },
  {
    id: "7be4d5a1-0000-4000-8000-000000000002",
    host: "nw-file01",
    os: "windows",
    osName: "Windows Server 2016 Standard",
    osVersion: "10.0.14393",
    families: ["windows"],
    ip: "10.20.1.21",
    seenMinutesAgo: 11,
    groups: [G_SERVERS],
    lifecycle: { name: "Windows Server 2016", endsInDays: 10 },
    manager: "windows-update",
    extraUpdates: 2,
    hw: {
      maker: "Dell Inc.",
      model: "PowerEdge R340",
      cpu: "Intel Xeon E-2236",
      cores: 6,
      ramMb: 32768,
      disks: [
        ["C:", 223, 61],
        ["D:", 3726, 904],
      ],
      uptimeDays: 61,
      reboot: true,
    },
  },
  {
    id: "c1d20e77-0000-4000-8000-000000000003",
    host: "nw-db01",
    os: "linux",
    osName: "Debian GNU/Linux 12 (bookworm)",
    osVersion: "12",
    families: ["linux", "debian_based", "debian"],
    ip: "10.20.3.5",
    seenMinutesAgo: 4,
    groups: [G_SERVERS],
    lifecycle: { name: "Debian 12", endsInDays: 1248 },
    manager: "apt",
    extraUpdates: 3,
    hw: {
      maker: "Supermicro",
      model: "SYS-5019C-MR",
      cpu: "Intel Xeon E-2278G",
      cores: 16,
      ramMb: 65536,
      disks: [["/", 931, 402]],
      uptimeDays: 88,
      reboot: false,
    },
  },
  {
    id: "9a06b3f4-0000-4000-8000-000000000004",
    host: "nw-app01",
    os: "linux",
    osName: "Rocky Linux 8.9",
    osVersion: "8.9",
    families: ["linux", "redhat"],
    ip: "10.20.2.30",
    seenMinutesAgo: 9,
    groups: [G_SERVERS],
    lifecycle: { name: "Rocky Linux 8", endsInDays: 1611 },
    manager: "dnf",
    extraUpdates: 4,
    hw: {
      maker: "VMware, Inc.",
      model: "VMware Virtual Platform",
      cpu: "Intel Xeon Gold 6248R",
      cores: 8,
      ramMb: 16384,
      disks: [["/", 200, 87]],
      uptimeDays: 41,
      reboot: false,
    },
  },
  {
    id: "e5a7c812-0000-4000-8000-000000000005",
    host: "nw-web01",
    os: "linux",
    osName: "Ubuntu 22.04.4 LTS",
    osVersion: "22.04",
    families: ["linux", "debian_based", "ubuntu"],
    ip: "10.20.2.11",
    seenMinutesAgo: 3,
    groups: [G_WEB],
    lifecycle: { name: "Ubuntu 22.04 LTS", endsInDays: 1214 },
    manager: "apt",
    extraUpdates: 5,
    hw: {
      maker: "VMware, Inc.",
      model: "VMware Virtual Platform",
      cpu: "Intel Xeon Gold 6248R",
      cores: 4,
      ramMb: 8192,
      disks: [["/", 80, 31]],
      uptimeDays: 17,
      reboot: true,
    },
  },
  {
    id: "2d4f8b09-0000-4000-8000-000000000006",
    host: "nw-web02",
    os: "linux",
    osName: "Ubuntu 20.04.6 LTS",
    osVersion: "20.04",
    families: ["linux", "debian_based", "ubuntu"],
    ip: "10.20.2.12",
    seenMinutesAgo: 14,
    groups: [G_WEB],
    lifecycle: { name: "Ubuntu 20.04 LTS", endsInDays: -245 },
    manager: "apt",
    extraUpdates: 6,
    hw: {
      maker: "VMware, Inc.",
      model: "VMware Virtual Platform",
      cpu: "Intel Xeon Gold 6248R",
      cores: 4,
      ramMb: 8192,
      disks: [["/", 80, 19]],
      uptimeDays: 203,
      reboot: true,
    },
  },
  {
    id: "b83e61dc-0000-4000-8000-000000000007",
    host: "nw-fin-07",
    os: "windows",
    osName: "Windows 11 Pro 25H2",
    osVersion: "10.0.26200",
    families: ["windows"],
    ip: "10.20.5.47",
    seenMinutesAgo: 22,
    groups: [G_WORKSTATIONS],
    lifecycle: { name: "Windows 11 25H2", endsInDays: 280 },
    manager: "windows-update",
    extraUpdates: 1,
    hw: {
      maker: "Lenovo",
      model: "ThinkPad T14 Gen 4",
      cpu: "Intel Core i7-1355U",
      cores: 10,
      ramMb: 16384,
      disks: [["C:", 476, 233]],
      uptimeDays: 4,
      reboot: false,
    },
  },
  {
    id: "61c9a4e5-0000-4000-8000-000000000008",
    host: "nw-design-03",
    os: "windows",
    osName: "Windows 10 Pro 22H2",
    osVersion: "10.0.19045",
    families: ["windows"],
    ip: "10.20.5.63",
    seenMinutesAgo: 3 * 24 * 60 + 40,
    groups: [G_WORKSTATIONS],
    lifecycle: { name: "Windows 10 22H2", endsInDays: -444 },
    manager: "windows-update",
    extraUpdates: 2,
    hw: {
      maker: "HP",
      model: "Z2 Tower G9",
      cpu: "Intel Core i9-12900K",
      cores: 16,
      ramMb: 65536,
      disks: [["C:", 953, 118]],
      uptimeDays: 2,
      reboot: true,
    },
  },
];

const STALE_AFTER = 48 * HOUR;

// ------------------------------------------------------------------ vulnerabilities

interface CveSpec {
  desc: string;
  cvss: number;
  epss: number;
  exploit: boolean;
  /** CISA "known exploited" entry: days after it was listed that the fix was due, and when it was listed (days ago). */
  kev?: { listedDaysAgo: number; ransomware?: boolean };
}

const CVES: Record<string, CveSpec> = {
  "CVE-2021-44228": {
    desc: "Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP and other endpoints, allowing remote code execution (Log4Shell).",
    cvss: 10,
    epss: 0.97,
    exploit: true,
    kev: { listedDaysAgo: 30, ransomware: true },
  },
  "CVE-2021-4034": {
    desc: "A local privilege escalation in polkit's pkexec allows an unprivileged user to gain root (PwnKit).",
    cvss: 7.8,
    epss: 0.95,
    exploit: true,
    kev: { listedDaysAgo: 27 },
  },
  "CVE-2021-3156": {
    desc: "Heap-based buffer overflow in sudo's sudoedit handling lets a local user gain root (Baron Samedit).",
    cvss: 7.8,
    epss: 0.94,
    exploit: true,
    kev: { listedDaysAgo: 12 },
  },
  "CVE-2023-44487": {
    desc: "The HTTP/2 protocol allows a denial of service by rapidly resetting streams (HTTP/2 Rapid Reset).",
    cvss: 7.5,
    epss: 0.94,
    exploit: true,
    kev: { listedDaysAgo: 17 },
  },
  "CVE-2023-4863": {
    desc: "Heap buffer overflow in libwebp, used by browsers and other apps, allows code execution from a crafted image.",
    cvss: 8.8,
    epss: 0.91,
    exploit: true,
    kev: { listedDaysAgo: 22 },
  },
  "CVE-2023-38831": {
    desc: "RARLAB WinRAR runs attacker-controlled code when a user opens a crafted archive containing a benign-looking file.",
    cvss: 7.8,
    epss: 0.93,
    exploit: true,
    kev: { listedDaysAgo: 24 },
  },
  "CVE-2023-23397": {
    desc: "Microsoft Outlook elevation of privilege: a crafted message leaks the user's NTLM hash without any click.",
    cvss: 9.8,
    epss: 0.94,
    exploit: true,
    kev: { listedDaysAgo: 25 },
  },
  "CVE-2024-6387": {
    desc: "A race condition in OpenSSH's server (sshd) can let an unauthenticated remote attacker run code as root (regreSSHion).",
    cvss: 8.1,
    epss: 0.08,
    exploit: true,
  },
  "CVE-2024-7348": {
    desc: "Time-of-check race in PostgreSQL pg_dump lets an object creator run arbitrary SQL as the user running the dump.",
    cvss: 8.8,
    epss: 0.003,
    exploit: false,
  },
  "CVE-2023-31102": {
    desc: "Integer underflow in 7-Zip's PPMd handling allows code execution when a crafted archive is extracted.",
    cvss: 7.8,
    epss: 0.05,
    exploit: false,
  },
  "CVE-2022-3602": {
    desc: "A buffer overflow in OpenSSL's X.509 certificate verification can crash a process or possibly run code.",
    cvss: 7.5,
    epss: 0.05,
    exploit: false,
  },
  "CVE-2023-4408": {
    desc: "BIND 9 spends excessive CPU time checking DNS messages with many records, causing denial of service.",
    cvss: 7.5,
    epss: 0.04,
    exploit: false,
  },
  "CVE-2023-48795": {
    desc: "The SSH transport protocol with certain ciphers allows prefix truncation that can downgrade connection security (Terrapin).",
    cvss: 5.9,
    epss: 0.05,
    exploit: true,
  },
  "CVE-2022-3715": {
    desc: "A flaw in bash's valid_parameter_transform can lead to memory corruption.",
    cvss: 7.8,
    epss: 0.003,
    exploit: false,
  },
  "CVE-2023-24329": {
    desc: "Python's urllib.parse does not strip leading blanks, so URL blocklists can be bypassed.",
    cvss: 7.5,
    epss: 0.01,
    exploit: false,
  },
  "CVE-2023-2650": {
    desc: "Processing a malformed ASN.1 object identifier in OpenSSL can take a very long time (denial of service).",
    cvss: 6.5,
    epss: 0.004,
    exploit: false,
  },
  "CVE-2023-5678": {
    desc: "Generating or checking very long Diffie-Hellman keys in OpenSSL can be slow (denial of service).",
    cvss: 5.3,
    epss: 0.002,
    exploit: false,
  },
  "CVE-2024-0727": {
    desc: "Processing a malformed PKCS12 file in OpenSSL can crash the application.",
    cvss: 5.5,
    epss: 0.001,
    exploit: false,
  },
  "CVE-2023-27043": {
    desc: "Python's email parsing accepts malformed addresses, which can confuse applications that validate them.",
    cvss: 5.3,
    epss: 0.002,
    exploit: false,
  },
  "CVE-2023-4641": {
    desc: "The shadow password tools can leak a password to memory when a password change fails.",
    cvss: 5.5,
    epss: 0.0005,
    exploit: false,
  },
  "CVE-2023-4016": {
    desc: "procps ps can overflow a buffer when reading unusual process names.",
    cvss: 3.3,
    epss: 0.0005,
    exploit: false,
  },
  "CVE-2022-3219": {
    desc: "GnuPG can be made to spend excessive time on a key with many signatures (denial of service).",
    cvss: 3.3,
    epss: 0.0004,
    exploit: false,
  },
  "CVE-2024-31497": {
    desc: "PuTTY before 0.81 leaks a private key through biased ECDSA nonces with NIST P-521 keys.",
    cvss: 5.9,
    epss: 0.01,
    exploit: false,
  },
};

type Fix = { fixed: string | null; source: "distro" | "upstream" | null };

interface FindingSpec {
  cve: string;
  host: string;
  pkg: string;
  version: string;
  fix: Fix;
  source: InstallSource;
  /** How long ago the finding was first seen, in days. */
  days: number;
  status?: RiskStatus;
}

const D = (fixed: string): Fix => ({ fixed, source: "distro" });
const U = (fixed: string): Fix => ({ fixed, source: "upstream" });
const NOFIX: Fix = { fixed: null, source: null };

const FINDINGS: FindingSpec[] = [
  // Known-exploited: these are what "Fix this first" leads with.
  {
    cve: "CVE-2021-44228",
    host: "nw-app01",
    pkg: "log4j-core",
    version: "2.14.1",
    fix: U("2.17.1"),
    source: "rpm",
    days: 41,
  },
  {
    cve: "CVE-2021-4034",
    host: "nw-web02",
    pkg: "policykit-1",
    version: "0.105-26ubuntu1.1",
    fix: D("0.105-26ubuntu1.3"),
    source: "dpkg",
    days: 58,
  },
  {
    cve: "CVE-2021-3156",
    host: "nw-web02",
    pkg: "sudo",
    version: "1.8.31-1ubuntu1.1",
    fix: D("1.8.31-1ubuntu1.5"),
    source: "dpkg",
    days: 58,
  },
  {
    cve: "CVE-2023-44487",
    host: "nw-web01",
    pkg: "nginx",
    version: "1.18.0-6ubuntu14.3",
    fix: D("1.18.0-6ubuntu14.4"),
    source: "dpkg",
    days: 16,
  },
  {
    cve: "CVE-2023-44487",
    host: "nw-web02",
    pkg: "nginx",
    version: "1.18.0-6ubuntu14.3",
    fix: D("1.18.0-6ubuntu14.4"),
    source: "dpkg",
    days: 16,
  },
  {
    cve: "CVE-2023-4863",
    host: "nw-design-03",
    pkg: "Google Chrome",
    version: "115.0.5790.171",
    fix: U("116.0.5845.187"),
    source: "wmi",
    days: 23,
  },
  {
    cve: "CVE-2023-38831",
    host: "nw-design-03",
    pkg: "WinRAR",
    version: "6.21",
    fix: U("6.23"),
    source: "wmi",
    days: 25,
  },
  {
    cve: "CVE-2023-38831",
    host: "nw-fin-07",
    pkg: "WinRAR",
    version: "6.22",
    fix: U("6.23"),
    source: "wmi",
    days: 25,
  },
  {
    cve: "CVE-2023-23397",
    host: "nw-fin-07",
    pkg: "Microsoft Outlook",
    version: "16.0.16130",
    fix: U("16.0.16227"),
    source: "wmi",
    days: 27,
  },
  // High and medium.
  {
    cve: "CVE-2024-6387",
    host: "nw-web01",
    pkg: "openssh-server",
    version: "1:8.9p1-3ubuntu0.6",
    fix: D("1:8.9p1-3ubuntu0.10"),
    source: "dpkg",
    days: 8,
  },
  {
    cve: "CVE-2024-7348",
    host: "nw-db01",
    pkg: "postgresql-15",
    version: "15.6-0+deb12u1",
    fix: D("15.8-0+deb12u1"),
    source: "dpkg",
    days: 19,
  },
  {
    cve: "CVE-2023-31102",
    host: "nw-dc01",
    pkg: "7-Zip",
    version: "22.01",
    fix: U("23.01"),
    source: "wmi",
    days: 35,
  },
  {
    cve: "CVE-2023-31102",
    host: "nw-file01",
    pkg: "7-Zip",
    version: "22.01",
    fix: U("23.01"),
    source: "wmi",
    days: 35,
  },
  {
    cve: "CVE-2022-3602",
    host: "nw-web02",
    pkg: "openssl",
    version: "3.0.2-0ubuntu1.6",
    fix: D("3.0.2-0ubuntu1.7"),
    source: "dpkg",
    days: 44,
  },
  {
    cve: "CVE-2023-4408",
    host: "nw-app01",
    pkg: "bind-libs",
    version: "9.11.36-8.el8",
    fix: D("9.11.36-13.el8"),
    source: "rpm",
    days: 12,
  },
  {
    cve: "CVE-2023-48795",
    host: "nw-file01",
    pkg: "PuTTY",
    version: "0.78",
    fix: U("0.80"),
    source: "wmi",
    days: 31,
  },
  {
    cve: "CVE-2023-48795",
    host: "nw-fin-07",
    pkg: "PuTTY",
    version: "0.78",
    fix: U("0.80"),
    source: "wmi",
    days: 31,
  },
  {
    cve: "CVE-2024-31497",
    host: "nw-fin-07",
    pkg: "PuTTY",
    version: "0.78",
    fix: U("0.81"),
    source: "wmi",
    days: 22,
  },
  {
    cve: "CVE-2022-3715",
    host: "nw-db01",
    pkg: "bash",
    version: "5.2.15-2",
    fix: NOFIX,
    source: "dpkg",
    days: 70,
  },
  {
    cve: "CVE-2022-3715",
    host: "nw-web01",
    pkg: "bash",
    version: "5.1-6ubuntu1",
    fix: D("5.1-6ubuntu1.1"),
    source: "dpkg",
    days: 70,
  },
  {
    cve: "CVE-2023-24329",
    host: "nw-web01",
    pkg: "python3.10",
    version: "3.10.6-1~22.04",
    fix: D("3.10.12-1~22.04.3"),
    source: "dpkg",
    days: 47,
  },
  {
    cve: "CVE-2023-24329",
    host: "nw-web02",
    pkg: "python3.8",
    version: "3.8.10-0ubuntu1~20.04.5",
    fix: D("3.8.10-0ubuntu1~20.04.8"),
    source: "dpkg",
    days: 47,
  },
  {
    cve: "CVE-2023-24329",
    host: "nw-app01",
    pkg: "python39",
    version: "3.9.16-1.el8",
    fix: D("3.9.18-1.el8"),
    source: "rpm",
    days: 47,
  },
  {
    cve: "CVE-2023-2650",
    host: "nw-web01",
    pkg: "openssl",
    version: "3.0.2-0ubuntu1.6",
    fix: D("3.0.2-0ubuntu1.10"),
    source: "dpkg",
    days: 52,
  },
  {
    cve: "CVE-2023-2650",
    host: "nw-db01",
    pkg: "openssl",
    version: "3.0.9-1",
    fix: D("3.0.11-1~deb12u2"),
    source: "dpkg",
    days: 52,
  },
  {
    cve: "CVE-2023-2650",
    host: "nw-app01",
    pkg: "openssl-libs",
    version: "1.1.1k-9.el8",
    fix: D("1.1.1k-12.el8_9"),
    source: "rpm",
    days: 52,
  },
  {
    cve: "CVE-2023-5678",
    host: "nw-web01",
    pkg: "openssl",
    version: "3.0.2-0ubuntu1.6",
    fix: D("3.0.2-0ubuntu1.13"),
    source: "dpkg",
    days: 33,
  },
  {
    cve: "CVE-2023-5678",
    host: "nw-db01",
    pkg: "openssl",
    version: "3.0.9-1",
    fix: D("3.0.11-1~deb12u2"),
    source: "dpkg",
    days: 33,
  },
  {
    cve: "CVE-2024-0727",
    host: "nw-web02",
    pkg: "openssl",
    version: "1.1.1f-1ubuntu2.16",
    fix: D("1.1.1f-1ubuntu2.22"),
    source: "dpkg",
    days: 29,
  },
  {
    cve: "CVE-2024-0727",
    host: "nw-app01",
    pkg: "openssl-libs",
    version: "1.1.1k-9.el8",
    fix: D("1.1.1k-12.el8_9"),
    source: "rpm",
    days: 29,
  },
  {
    cve: "CVE-2023-27043",
    host: "nw-web01",
    pkg: "python3.10",
    version: "3.10.6-1~22.04",
    fix: D("3.10.12-1~22.04.4"),
    source: "dpkg",
    days: 38,
  },
  {
    cve: "CVE-2023-27043",
    host: "nw-db01",
    pkg: "python3.11",
    version: "3.11.2-6",
    fix: NOFIX,
    source: "dpkg",
    days: 38,
  },
  {
    cve: "CVE-2023-4641",
    host: "nw-web02",
    pkg: "passwd",
    version: "1:4.8.1-1ubuntu5.20.04.4",
    fix: D("1:4.8.1-1ubuntu5.20.04.5"),
    source: "dpkg",
    days: 60,
  },
  {
    cve: "CVE-2023-4641",
    host: "nw-db01",
    pkg: "passwd",
    version: "1:4.13+dfsg1-1",
    fix: NOFIX,
    source: "dpkg",
    days: 60,
  },
  // Low.
  {
    cve: "CVE-2023-4016",
    host: "nw-web01",
    pkg: "procps",
    version: "2:3.3.17-6ubuntu2",
    fix: D("2:3.3.17-6ubuntu2.1"),
    source: "dpkg",
    days: 64,
  },
  {
    cve: "CVE-2023-4016",
    host: "nw-web02",
    pkg: "procps",
    version: "2:3.3.16-1ubuntu2.3",
    fix: NOFIX,
    source: "dpkg",
    days: 64,
  },
  {
    cve: "CVE-2022-3219",
    host: "nw-web01",
    pkg: "gpg",
    version: "2.2.27-3ubuntu2.1",
    fix: NOFIX,
    source: "dpkg",
    days: 80,
  },
  {
    cve: "CVE-2022-3219",
    host: "nw-db01",
    pkg: "gpg",
    version: "2.2.40-1.1",
    fix: NOFIX,
    source: "dpkg",
    days: 80,
  },
  // A few that were already dealt with, so the Risks page shows history.
  {
    cve: "CVE-2021-3156",
    host: "nw-app01",
    pkg: "sudo",
    version: "1.8.29-8.el8",
    fix: D("1.9.5p2-1.el8_9"),
    source: "rpm",
    days: 30,
    status: "resolved",
  },
  {
    cve: "CVE-2024-6387",
    host: "nw-db01",
    pkg: "openssh-server",
    version: "1:9.2p1-2+deb12u2",
    fix: D("1:9.2p1-2+deb12u3"),
    source: "dpkg",
    days: 21,
    status: "resolved",
  },
  {
    cve: "CVE-2022-3715",
    host: "nw-app01",
    pkg: "bash",
    version: "4.4.20-4.el8_6",
    fix: NOFIX,
    source: "rpm",
    days: 70,
    status: "acknowledged",
  },
  {
    cve: "CVE-2023-4016",
    host: "nw-db01",
    pkg: "procps",
    version: "2:4.0.2-3",
    fix: NOFIX,
    source: "dpkg",
    days: 64,
    status: "false_positive",
  },
];

// ------------------------------------------------------------------ scoring (same formula as the server)

export function score(cvss: number, epss: number, exploit: boolean): number {
  return Math.min(
    100,
    Math.round((cvss * 7 + epss * 200 + (exploit ? 10 : 0)) * 10) / 10,
  );
}
export function severityOf(s: number): Severity {
  return s >= 80 ? "CRITICAL" : s >= 60 ? "HIGH" : s >= 30 ? "MEDIUM" : "LOW";
}

function fixCommand(f: FindingSpec): string | null {
  if (!f.fix.fixed) return null;
  if (f.source === "dpkg")
    return `sudo apt-get install --only-upgrade ${f.pkg}`;
  if (f.source === "rpm" && f.fix.source === "distro")
    return `sudo dnf upgrade ${f.pkg}`;
  if (f.source === "wmi") return `winget upgrade --name "${f.pkg}"`;
  return null;
}

const spec = (host: string) => MACHINES.find((m) => m.host === host)!;

function buildRisks(): Risk[] {
  return FINDINGS.map((f, i) => {
    const cve = CVES[f.cve];
    const s = score(cve.cvss, cve.epss, cve.exploit);
    const m = spec(f.host);
    const status = f.status ?? "open";
    return {
      id: `demo-risk-${String(i + 1).padStart(3, "0")}`,
      cve_id: f.cve,
      cve_description: cve.desc,
      package_name: f.pkg,
      package_version: f.version,
      agent_id: m.id,
      hostname: m.host,
      cvss_score: cve.cvss,
      epss_score: cve.epss,
      has_exploit: cve.exploit,
      final_score: s,
      severity_label: severityOf(s),
      status,
      resolved_at: status === "resolved" ? ago(6 * DAY) : null,
      computed_at: ago(f.days * DAY),
      fixed_version: f.fix.fixed,
      fix_source: f.fix.source,
      fix_command: fixCommand(f),
      advisory_url: `https://nvd.nist.gov/vuln/detail/${f.cve}`,
    };
  });
}

// ------------------------------------------------------------------ machines

function inGroup(m: MachineSpec, groupId?: string): boolean {
  return !groupId || m.groups.includes(groupId);
}

export function scopedMachines(groupId?: string): MachineSpec[] {
  return MACHINES.filter((m) => inGroup(m, groupId));
}

const openOnly = (r: Risk) => r.status === "open";

function riskSummary(rows: Risk[]) {
  const c = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const r of rows) {
    if (!openOnly(r)) continue;
    c[r.severity_label.toLowerCase() as keyof typeof c] += 1;
  }
  return c;
}

function updateItems(m: MachineSpec): PendingUpdate[] {
  const risks = buildRisks().filter(
    (r) => r.hostname === m.host && openOnly(r) && r.fixed_version,
  );
  const byPkg = new Map<string, Risk[]>();
  for (const r of risks)
    byPkg.set(r.package_name, [...(byPkg.get(r.package_name) ?? []), r]);
  const items: PendingUpdate[] = [];
  for (const [name, rs] of byPkg) {
    const first = rs[0];
    items.push({
      name,
      arch: m.os === "windows" ? "x64" : "amd64",
      installed_version: first.package_version,
      available_version: first.fixed_version!,
      security: true,
      repo:
        m.os === "windows"
          ? "winget"
          : m.manager === "dnf"
            ? "baseos"
            : `${m.osName.split(" ")[0].toLowerCase()}-security`,
      title: m.os === "windows" ? `${name} ${first.fixed_version}` : null,
      severity: null,
      cve_ids: rs.map((r) => r.cve_id),
      reboot_required: m.os === "windows" ? false : null,
      clears: rs.map((r) => ({
        cve_id: r.cve_id,
        severity: r.severity_label,
        score: r.final_score,
      })),
      related: 0,
    });
  }
  const filler =
    m.os === "windows"
      ? ["Microsoft .NET Runtime", "Microsoft Edge WebView2"]
      : ["tzdata", "vim-common", "ca-certificates", "less", "curl", "man-db"];
  for (let i = 0; i < m.extraUpdates; i++) {
    const name = filler[i % filler.length];
    items.push({
      name,
      arch: m.os === "windows" ? "x64" : "all",
      installed_version: "1.0",
      available_version: "1.1",
      security: false,
      repo: m.os === "windows" ? "winget" : "updates",
      title: null,
      severity: null,
      cve_ids: [],
      reboot_required: null,
      clears: [],
      related: 0,
    });
  }
  return items;
}

function lifecycleOf(m: MachineSpec): Lifecycle {
  const d = m.lifecycle.endsInDays;
  return {
    name: m.lifecycle.name,
    ends_on: d === null ? null : day(Date.now() + d * DAY),
    status:
      d === null || d > 180 ? "supported" : d >= 0 ? "ending_soon" : "ended",
  };
}

function toMachine(m: MachineSpec, risks: Risk[]): Machine {
  const seen = m.seenMinutesAgo * MIN;
  const stale = seen > STALE_AFTER;
  const items = updateItems(m);
  return {
    agent_id: m.id,
    hostname: m.host,
    display_name: null,
    os_families: m.families,
    os_type: m.os,
    os_version: m.osName,
    ip_address: m.ip,
    last_seen_at: ago(seen),
    is_active: !stale,
    stale,
    groups: m.groups.map((g) => ({
      id: g,
      name: DEMO_GROUPS.find((x) => x.id === g)!.name,
    })),
    risk_summary: riskSummary(risks.filter((r) => r.agent_id === m.id)),
    lifecycle: lifecycleOf(m),
    updates: {
      total: items.length,
      security: items.filter((i) => i.security).length,
      security_known: true,
      checked_at: ago(Math.min(seen, 3 * HOUR)),
      manager: m.manager,
    },
    jobs_enabled: true,
    reboot_enabled: true,
    scripts_enabled: false,
  };
}

export function machines(groupId?: string): MachinesResponse {
  const risks = buildRisks();
  const items = scopedMachines(groupId).map((m) => toMachine(m, risks));
  return { items, total: items.length };
}

export function groups(): Group[] {
  return DEMO_GROUPS.map((g) => ({
    ...g,
    machine_count: MACHINES.filter((m) => m.groups.includes(g.id)).length,
  }));
}

export function hardware(agentId: string): Hardware | null {
  const m = MACHINES.find((x) => x.id === agentId);
  if (!m) return null;
  return {
    agent_id: m.id,
    updated_at: ago(Math.min(m.seenMinutesAgo * MIN, 6 * HOUR)),
    os_name: m.osName,
    os_build: m.osVersion,
    os_edition: null,
    manufacturer: m.hw.maker,
    model: m.hw.model,
    serial_number: `SAMPLE-${m.host.toUpperCase()}`,
    cpu_model: m.hw.cpu,
    cpu_cores: m.hw.cores,
    ram_mb: m.hw.ramMb,
    disks: m.hw.disks.map(([name, total, free]) => ({
      name,
      total_gb: total,
      free_gb: free,
    })),
    mac_addresses: null,
    uptime_seconds: m.hw.uptimeDays * 86_400,
    reboot_required: m.hw.reboot,
  };
}

export function machineUpdates(agentId: string): MachineUpdates | null {
  const m = MACHINES.find((x) => x.id === agentId);
  if (!m) return null;
  const items = updateItems(m);
  return {
    agent_id: m.id,
    manager: m.manager,
    checked_at: ago(Math.min(m.seenMinutesAgo * MIN, 3 * HOUR)),
    total: items.length,
    security_total: items.filter((i) => i.security).length,
    security_known: true,
    truncated: false,
    items,
  };
}

/** Three update requests, so the machine panel shows how patching looks: two done, one waiting for an admin. Never real. */
export function jobs(agentId?: string): {
  items: Job[];
  jobs_configured: boolean;
} {
  const job = (o: {
    id: string;
    host: string;
    packages: string[];
    status: Job["status"];
    createdAgo: number;
    before?: string;
    after?: string;
  }): Job => {
    const m = spec(o.host);
    const done = o.status === "succeeded";
    return {
      id: o.id,
      agent_id: m.id,
      hostname: m.host,
      kind: "upgrade_packages",
      packages: o.packages,
      dry_run: false,
      status: o.status,
      requested_by_email: "priya@northwind.example",
      approved_by_email: done ? "sam@northwind.example" : null,
      created_at: ago(o.createdAgo),
      approved_at: done ? ago(o.createdAgo - 10 * MIN) : null,
      started_at: done ? ago(o.createdAgo - 12 * MIN) : null,
      finished_at: done ? ago(o.createdAgo - 14 * MIN) : null,
      expires_at: done ? null : ago(-2 * DAY),
      can_approve: !done,
      result: done
        ? {
            summary: "1 package upgraded",
            packages: [
              {
                name: o.packages[0],
                before: o.before ?? null,
                after: o.after ?? null,
              },
            ],
            output: "",
            reboot_required: false,
          }
        : null,
      reboot: "never",
      ignore_window: false,
      attempt: done ? 1 : 0,
      max_attempts: 3,
      not_before: null,
      waiting_for_window: false,
      window_opens_at: null,
      policy_name: null,
      ring: null,
      batch_id: null,
      catalog_item: null,
      script_name: null,
    };
  };
  const all: Job[] = [
    job({
      id: "demo-job-1",
      host: "nw-web01",
      packages: ["nginx"],
      status: "pending_approval",
      createdAgo: 25 * MIN,
    }),
    job({
      id: "demo-job-2",
      host: "nw-db01",
      packages: ["openssh-server"],
      status: "succeeded",
      createdAgo: 2 * DAY,
      before: "1:9.2p1-2+deb12u2",
      after: "1:9.2p1-2+deb12u3",
    }),
    job({
      id: "demo-job-3",
      host: "nw-app01",
      packages: ["sudo"],
      status: "succeeded",
      createdAgo: 6 * DAY,
      before: "1.8.29-8.el8",
      after: "1.9.5p2-1.el8_9",
    }),
  ];
  return {
    items: agentId ? all.filter((j) => j.agent_id === agentId) : all,
    jobs_configured: true,
  };
}

// ------------------------------------------------------------------ risks

export function risks(f: {
  severity?: string | null;
  status?: string | null;
  agent_id?: string | null;
  group_id?: string | null;
  os?: string | null;
  search?: string | null;
  page?: number;
  page_size?: number;
}): RisksPage {
  const groupIds = new Set(
    scopedMachines(f.group_id ?? undefined).map((m) => m.id),
  );
  const q = (f.search ?? "").trim().toLowerCase();
  let rows = buildRisks().filter((r) => groupIds.has(r.agent_id));
  if (f.severity) rows = rows.filter((r) => r.severity_label === f.severity);
  if (f.status) rows = rows.filter((r) => r.status === f.status);
  if (f.agent_id) rows = rows.filter((r) => r.agent_id === f.agent_id);
  if (f.os) {
    rows = rows.filter((r) =>
      spec(r.hostname).families.includes(f.os as OsFamily),
    );
  }
  if (q) {
    rows = rows.filter(
      (r) =>
        r.cve_id.toLowerCase().includes(q) ||
        r.package_name.toLowerCase().includes(q) ||
        r.hostname.toLowerCase().includes(q) ||
        r.cve_description.toLowerCase().includes(q),
    );
  }
  rows.sort(
    (a, b) => b.final_score - a.final_score || a.cve_id.localeCompare(b.cve_id),
  );
  const page = Math.max(1, f.page ?? 1);
  const pageSize = Math.min(200, Math.max(1, f.page_size ?? 25));
  return {
    items: rows.slice((page - 1) * pageSize, page * pageSize),
    total: rows.length,
    page,
    page_size: pageSize,
  };
}

export type { RiskFilters };

// ------------------------------------------------------------------ actions ("Fix this first")

function buildActions(groupId?: string): {
  actions: Action[];
  noFix: Action[];
  openFindings: number;
} {
  const ids = new Set(scopedMachines(groupId).map((m) => m.id));
  const open = buildRisks().filter((r) => openOnly(r) && ids.has(r.agent_id));
  const totalScore = open.reduce((n, r) => n + r.final_score, 0) || 1;
  const groupsMap = new Map<string, Risk[]>();
  for (const r of open) {
    const key = `${r.package_name}|${r.package_version}|${r.fixed_version ?? "nofix"}`;
    groupsMap.set(key, [...(groupsMap.get(key) ?? []), r]);
  }
  const all: Action[] = [];
  for (const [, rs] of groupsMap) {
    const first = rs[0];
    const fixable = first.fixed_version !== null;
    const machineIds = [...new Set(rs.map((r) => r.agent_id))];
    const cves = [...new Set(rs.map((r) => r.cve_id))];
    const kevCves = cves.filter((c) => CVES[c].kev);
    const worst = rs.reduce((a, b) => (b.final_score > a.final_score ? b : a));
    const cleared = fixable ? rs.length : 0;
    const spec0 = spec(first.hostname);
    const kevListed = kevCves.map((c) => CVES[c].kev!.listedDaysAgo);
    all.push({
      key: `demo-${first.package_name}-${first.package_version}`
        .toLowerCase()
        .replace(/[^a-z0-9.-]+/g, "-"),
      package_name: first.package_name,
      installed_version: first.package_version,
      install_source:
        spec0.os === "windows"
          ? "wmi"
          : spec0.manager === "dnf"
            ? "rpm"
            : "dpkg",
      os_type: spec0.os,
      target_version: first.fixed_version ?? null,
      fix_source: first.fix_source ?? null,
      fix_command: first.fix_command ?? null,
      machine_count: machineIds.length,
      machines: machineIds.map((id) => ({
        agent_id: id,
        hostname: MACHINES.find((m) => m.id === id)!.host,
      })),
      findings_cleared: cleared,
      findings_remaining: rs.length - cleared,
      worst_severity: worst.severity_label,
      top_score: worst.final_score,
      kev_count: kevCves.length,
      kev_due: kevListed.length
        ? day(Date.now() - Math.max(...kevListed) * DAY + 21 * DAY)
        : null,
      ransomware: kevCves.some((c) => CVES[c].kev?.ransomware),
      risk_removed_pct: fixable
        ? (rs.reduce((n, r) => n + r.final_score, 0) / totalScore) * 100
        : 0,
      cve_ids: cves,
    });
  }
  const order = (a: Action, b: Action) =>
    (b.kev_count > 0 ? 1 : 0) - (a.kev_count > 0 ? 1 : 0) ||
    (a.kev_due ?? "9999").localeCompare(b.kev_due ?? "9999") ||
    b.top_score - a.top_score ||
    b.risk_removed_pct - a.risk_removed_pct;
  const actions = all.filter((a) => a.target_version).sort(order);
  const noFix = all.filter((a) => !a.target_version).sort(order);
  return { actions, noFix, openFindings: open.length };
}

export function actions(limit?: number, groupId?: string): ActionsResponse {
  const { actions: a, noFix, openFindings } = buildActions(groupId);
  const top = a.slice(0, 5);
  return {
    actions: limit ? a.slice(0, limit) : a,
    no_fix: limit ? [] : noFix,
    open_findings: openFindings,
    top_actions_pct: top.reduce((n, x) => n + x.risk_removed_pct, 0),
    top_actions_count: top.length,
  };
}

export function actionGuide(key: string): Guide | null {
  const a = buildActions().actions.find((x) => x.key === key);
  if (!a) return null;
  const windows = a.os_type === "windows";
  const dnf = a.install_source === "rpm";
  const upgrade =
    a.fix_command ??
    (windows
      ? `winget upgrade --name "${a.package_name}"`
      : `sudo apt-get install --only-upgrade ${a.package_name}`);
  return {
    headline: `Update ${a.package_name} from ${a.installed_version} to ${a.target_version}`,
    risk: a.top_score >= 80 ? "medium" : "low",
    restart: windows
      ? "app"
      : a.package_name.match(/nginx|openssh|postgres/)
        ? "service"
        : "none",
    restart_text: windows
      ? `Close ${a.package_name} first. People using it will need to reopen it.`
      : a.package_name.match(/nginx|openssh|postgres/)
        ? `The ${a.package_name} service restarts during the update; connections drop for a few seconds.`
        : "No restart is needed for most updates like this one.",
    family: windows ? "windows" : dnf ? "redhat" : "debian_based",
    before: [
      "Check that a recent backup or snapshot of each machine exists.",
      "Do the least critical machine first, and check it before doing the rest.",
    ],
    steps: [
      {
        text: "Open a shell (or PowerShell as administrator) on the machine.",
        command: null,
      },
      { text: `Update ${a.package_name}.`, command: upgrade },
    ],
    could_break: [
      `Anything that depends on the behaviour of the older ${a.package_name} version.`,
    ],
    verify: [
      {
        text: "Check the installed version.",
        command: windows
          ? `winget list --name "${a.package_name}"`
          : dnf
            ? `rpm -q ${a.package_name}`
            : `dpkg -s ${a.package_name} | grep Version`,
      },
    ],
    rollback: [
      "Reinstall the previous version from your package source if the update causes problems.",
    ],
    notes: [
      "This is sample guidance from the demo. In a real account the guide is written for each action and operating system.",
    ],
  };
}

// ------------------------------------------------------------------ overview

export function exploitWatch(): ExploitWatchItem[] {
  const open = buildRisks().filter(openOnly);
  const machinesFor = (cve: string) =>
    new Set(open.filter((r) => r.cve_id === cve).map((r) => r.agent_id)).size;
  const pkgFor = (cve: string) =>
    open.find((r) => r.cve_id === cve)?.package_name ?? null;
  const kev = Object.entries(CVES)
    .filter(([, c]) => c.kev)
    .map(([id, c]) => ({
      cve_id: id,
      kind: "kev" as const,
      created_at: ago(c.kev!.listedDaysAgo * DAY),
      epss_before: null,
      epss_after: null,
      due_date: day(Date.now() - c.kev!.listedDaysAgo * DAY + 21 * DAY),
      machines: machinesFor(id),
      package: pkgFor(id),
    }));
  const epss: ExploitWatchItem[] = [
    {
      cve_id: "CVE-2024-6387",
      kind: "epss",
      created_at: ago(3 * DAY),
      epss_before: 0.02,
      epss_after: 0.08,
      due_date: null,
      machines: machinesFor("CVE-2024-6387"),
      package: pkgFor("CVE-2024-6387"),
    },
    {
      cve_id: "CVE-2023-48795",
      kind: "epss",
      created_at: ago(11 * DAY),
      epss_before: 0.01,
      epss_after: 0.05,
      due_date: null,
      machines: machinesFor("CVE-2023-48795"),
      package: pkgFor("CVE-2023-48795"),
    },
  ];
  return [...kev, ...epss]
    .filter((e) => e.machines > 0)
    .sort((a, b) => b.created_at.localeCompare(a.created_at));
}

export function summary(groupId?: string): DashboardSummary {
  const scope = scopedMachines(groupId);
  const ids = new Set(scope.map((m) => m.id));
  const rows = buildRisks().filter((r) => ids.has(r.agent_id));
  const open = riskSummary(rows);
  const stale = scope.filter(
    (m) => m.seenMinutesAgo * MIN > STALE_AFTER,
  ).length;
  const byCve = new Map<string, Risk[]>();
  for (const r of rows.filter(openOnly))
    byCve.set(r.cve_id, [...(byCve.get(r.cve_id) ?? []), r]);
  const top = [...byCve.entries()]
    .map(([cve, rs]) => ({
      cve_id: cve,
      description: CVES[cve].desc,
      affected_machines: new Set(rs.map((r) => r.agent_id)).size,
      final_score: rs[0].final_score,
      severity_label: rs[0].severity_label,
    }))
    .sort(
      (a, b) =>
        b.final_score - a.final_score ||
        b.affected_machines - a.affected_machines,
    )
    .slice(0, 5);
  // 30 days ending today: a gentle climb with some wiggle, finishing at the real current numbers.
  const trend: TrendPoint[] = [];
  for (let i = 0; i < 30; i++) {
    const back = 29 - i;
    const f = 0.55 + 0.45 * (i / 29);
    const wiggle = Math.round(Math.sin(i * 1.7) * 1.2);
    trend.push({
      date: day(Date.now() - back * DAY),
      critical:
        back === 0
          ? open.critical
          : Math.max(0, Math.round(open.critical * f) + wiggle),
      high:
        back === 0
          ? open.high
          : Math.max(0, Math.round(open.high * f) + wiggle),
    });
  }
  return {
    total_machines: scope.length,
    active_machines: scope.length - stale,
    stale_machines: stale,
    open_risks: open,
    top_cves: top,
    risk_trend: trend,
  };
}

// ------------------------------------------------------------------ numbers the compliance packs are built from

/** The counts the sample compliance and insurer packs are written from. scripts/demo-packs reads this. */
export function snapshot(groupId?: string) {
  const scope = scopedMachines(groupId);
  const ids = new Set(scope.map((m) => m.id));
  const rows = buildRisks().filter((r) => ids.has(r.agent_id));
  const open = rows.filter(openOnly);
  const kevOpen = open.filter((r) => CVES[r.cve_id].kev);
  const ageOf = (r: Risk) =>
    Math.round((Date.now() - Date.parse(r.computed_at)) / DAY);
  const deadline = (r: Risk) =>
    CVES[r.cve_id].kev
      ? 14
      : r.severity_label === "CRITICAL"
        ? 7
        : r.severity_label === "HIGH"
          ? 30
          : r.severity_label === "MEDIUM"
            ? 90
            : 180;
  const past = open.filter((r) => ageOf(r) > deadline(r));
  const pastBySev: Record<string, number> = {};
  for (const r of past)
    pastBySev[r.severity_label] = (pastBySev[r.severity_label] ?? 0) + 1;
  const updates = scope.map((m) => updateItems(m));
  const silent = scope.filter((m) => m.seenMinutesAgo * MIN > STALE_AFTER);
  const ended = scope.filter((m) => lifecycleOf(m).status === "ended");
  const soon = scope.filter((m) => lifecycleOf(m).status === "ending_soon");
  const resolved = rows.filter((r) => r.status === "resolved");
  return {
    scope: groupId
      ? (DEMO_GROUPS.find((g) => g.id === groupId)?.name ?? null)
      : null,
    machines: scope.length,
    silent: silent.length,
    silentNames: silent.map((m) => m.host),
    endedList: ended.map((m) => ({ machine: m.host, os: m.osName })),
    endingSoon: soon.length,
    open: open.length,
    openBySeverity: riskSummary(rows),
    knownExploited: kevOpen.length,
    past: past.length,
    pastBySeverity: pastBySev,
    updatesReported: scope.length - silent.length,
    updatesWaiting: updates.reduce((n, u) => n + u.length, 0),
    securityWaiting: updates.reduce(
      (n, u) => n + u.filter((i) => i.security).length,
      0,
    ),
    restartPending: scope.filter((m) => m.hw.reboot).length,
    resolvedInPeriod: resolved.length,
    packages: 1240 * scope.length,
    programs: 610 * scope.length,
  };
}

export const DEMO_ME = {
  user_id: "demo-user",
  email: "demo@vras.example",
  orgs: [DEMO_ORG],
  pending_invites: [],
  is_platform_admin: false,
  partner: null,
};
