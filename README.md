# CTI_V2 — Autonomous Cyber Threat Intelligence Platform

[![Python Version](https://img.shields.io/badge/python-3.14%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![LangGraph](https://img.shields.io/badge/LangGraph-1.2%2B-orange.svg)](https://langchain-ai.github.io/langgraph/)
[![React](https://img.shields.io/badge/React-19.2-61dafb.svg)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-8.3-646cff.svg)](https://vitejs.dev/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16%2B-336791.svg)](https://www.postgresql.org/)
[![Playwright](https://img.shields.io/badge/Playwright-1.63%2B-45ba4b.svg)](https://playwright.dev/)

**CTI_V2** is a modular, AI-powered Cyber Threat Intelligence (CTI) and automated reconnaissance platform. It combines automated OSINT discovery, full-spectrum 9-phase port scanning, multi-source vulnerability enrichment (NVD, CVE.org, EPSS, CISA KEV, OSV.dev, Exploit-DB), and an autonomous AI ReAct agent with Human-in-the-Loop verification—all managed through a responsive, cyberpunk-inspired web interface with live streaming progress, checkpointing, and pause/resume execution controls.

---

## Table of Contents

- [Key Features](#key-features)
- [System Architecture](#system-architecture)
- [Core Engines &amp; Pipelines](#core-engines--pipelines)
- [AI Agent &amp; Human-in-the-Loop](#ai-agent--human-in-the-loop)
- [Deep Reconnaissance &amp; Scanning](#deep-reconnaissance--scanning)
  - [9-Phase Nmap Engine](#9-phase-nmap-engine)
  - [Shodan Web Scraping Automation](#shodan-web-scraping-automation)
  - [Multi-Source CVE Mapping (NVD + OSINT)](#multi-source-cve-mapping-nvd--osint)
- [Web Applications &amp; UI](#web-applications--ui)
  - [1. AI Threat Analyst Chat (`/` &amp; `/chat`)](#1-ai-threat-analyst-chat---chat)
  - [2. Threat Search Engine (`/search`)](#2-threat-search-engine-search)
  - [3. Host Intelligence Page (`/ip/:ip`)](#3-host-intelligence-page-ipip)
  - [4. Vulnerability Intelligence Page (`/cve/:cveId`)](#4-vulnerability-intelligence-page-cvecveid)
  - [5. Cyberpunk 404 Error Page (`*`)](#5-cyberpunk-404-error-page-)
- [API Reference](#api-reference)
  - [Chat &amp; AI Agent Endpoints (7)](#chat--ai-agent-endpoints-7)
  - [Engine Lifecycle &amp; Streaming Endpoints (4)](#engine-lifecycle--streaming-endpoints-4)
  - [Threat Search &amp; OSINT Intelligence Endpoints (4)](#threat-search--osint-intelligence-endpoints-4)
  - [System &amp; Health Endpoints (3)](#system--health-endpoints-3)
- [Database Architecture](#database-architecture)
- [Prerequisites](#prerequisites)
  - [API Keys (Free)](#api-keys-free)
- [Installation &amp; Setup](#installation--setup)
  - [Step 1 — Clone the Repository](#step-1--clone-the-repository)
  - [Step 2 — Install Python Dependencies](#step-2--install-python-dependencies)
  - [Step 3 — Install Playwright Browser](#step-3--install-playwright-browser)
  - [Step 4 — Set Up PostgreSQL Database](#step-4--set-up-postgresql-database)
  - [Step 5 — Configure Environment Variables](#step-5--configure-environment-variables)
- [Running the Platform](#running-the-platform)
  - [Terminal 1 — Start the Backend API Server](#terminal-1--start-the-backend-api-server)
  - [Terminal 2 — Start the Frontend UI](#terminal-2--start-the-frontend-ui)
  - [Quick Start Checklist](#quick-start-checklist)
  - [CLI Interactive Mode (Alternative)](#cli-interactive-mode-alternative)
- [Project Directory Structure](#project-directory-structure)
- [Ethics &amp; Disclaimer](#ethics--disclaimer)
- [License &amp; Author](#license--author)

---

## Key Features

- **Autonomous AI Security Analyst**: LangGraph ReAct agent powered by Groq (`openai/gpt-oss-120b` for reasoning, `openai/gpt-oss-20b` for query generation) that reasons over threat queries, queries the local PostgreSQL CTI database, and coordinates background scanning engines.
- **Prebuilt SQL Database Toolkit**: Integrated LangChain `SQLDatabaseToolkit` with read-only enforcement (`SET default_transaction_read_only = ON`) for safe, autonomous database exploration — the agent can list tables, read schemas, and run SQL queries without risk of data mutation.
- **Token-Optimized Query Pipeline**: Custom `query_database` tool sends only a brief summary (row count + column names) to the LLM while streaming full structured results directly to the frontend via `db_results` SSE events — avoiding token limit exhaustion on rate-limited LLM APIs.
- **Human-in-the-Loop (HITL) Safeguards**: LangGraph interrupt mechanisms pause execution before launching active scans, requesting user authorization via interactive approval cards.
- **Three Specialized Recon Engines**:
  - **Natural Language Query Engine**: Converts conversational queries (e.g. *"Find vulnerable Apache servers in Germany"*) into Shodan search dorks, discovers IPs, runs deep scans, and maps CVEs.
  - **Direct IP Scanner Engine**: Performs 9-phase deep scans and Shodan reconnaissance directly on target IP lists.
  - **CVE Research Engine**: Directly fetches NVD metrics and runs automated OSINT enrichment (EPSS, CISA KEV, CVE.org, OSV.dev, Exploit-DB) on specific CVE IDs.
- **14-Day Scan Staleness Check**: Scanners automatically skip IPs that were scanned within the last 14 days to avoid redundant work. The agent informs users when data is fresh.
- **9-Phase Full-Spectrum Nmap Scanner**: Sequential multi-phase scanner with automated TCP, UDP, Service detection, OS fingerprinting, 64 NSE enumeration scripts, SSL ciphers, WHOIS/DNS/GeoIP, ACK firewall detection, IP protocols, and SCTP scans.
- **Per-Phase Checkpointing & Resumption**: Every Nmap phase and LangGraph engine step writes state to PostgreSQL, allowing immediate pause and resume without losing prior progress.
- **Multi-Source OSINT Enrichment**: Parallel CVE enrichment from 6 free public sources (NVD, CVE.org, FIRST EPSS, CISA KEV, OSV.dev, Exploit-DB) with per-source thread-safe rate limiters and 24-hour TTL cached catalogs.
- **Live SSE Streaming**: FastAPI server streams agent reasoning tokens and engine step-by-step execution metrics over Server-Sent Events (SSE).
- **Modern Chatbot UI with Tool Indicators**: Built with React 19, Vite, and Lucide icons — featuring collapsible tool execution indicators (like modern AI chatbots), formatted query result tables, real-time node progress trackers, pause/resume/stop controls, and GFM markdown rendering.
- **Internet Connectivity Monitor**: Background daemon thread continuously monitors internet connectivity via TCP socket pings to Cloudflare (`1.1.1.1:53`) and Google DNS (`8.8.8.8:53`). Automatically pauses all running engines when connectivity is lost (3-failure threshold) and resumes them when connection is restored (2-success threshold). The frontend displays a persistent red banner when offline and a green toast notification on reconnect, with engine sidebar showing "Paused (internet)" status for auto-paused engines.
- **LangSmith Observability**: Optional LangSmith/LangChain tracing integration — set `LANGCHAIN_TRACING_V2=true` and provide a `LANGCHAIN_API_KEY` to stream all agent reasoning, tool calls, and engine execution traces to LangSmith for debugging and monitoring.
- **Network Resilience**: LLM calls configured with `request_timeout=30` seconds and `max_retries=2` on both Groq ChatGroq instances to handle transient network issues gracefully.

---

## System Architecture

```
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                          REACT 19 FRONTEND (Vite)                                      │
│  ┌─────────────────────────┐  ┌──────────────────────────┐  ┌───────────────────┐  ┌────────────────┐  │
│  │ AI Chatbot (/ & /chat)  │  │ Threat Search (/search)  │  │ Host Intel (/ip)  │  │ Vuln Intel     │  │
│  │ Tool Use Indicators     │  │ 43-Filter Shodan Dorks   │  │ Nmap+Shodan Tabs  │  │ Local Assets & │  │
│  │ HITL Cards / DB Tables  │  │ Dynamic Aggregations     │  │ ACK Firewall/SSL  │  │ EPSS/KEV/CVSS  │  │
│  └─────────────────────────┘  └──────────────────────────┘  └───────────────────┘  └────────────────┘  │
└───────────────────────────────────────────────────┬────────────────────────────────────────────────────┘
                                                    │ HTTP REST / SSE Event Streams
                                                    ▼
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                     FASTAPI BACKEND (api_server.py)                                    │
│  • 18 REST & SSE Endpoints             • Server-Sent Events (SSE) Streaming • 43-Filter Dork Search   │
│  • Human-in-the-Loop Interruption      • Background Engine Thread Manager   • Local CTI Data APIs      │
│  • Internet Connectivity Monitor       • LangSmith Observability (optional) • Auto Pause/Resume        │
└───────────────────────────┬───────────────────────────────────────────┬────────────────────────────────┘
                            │                                           │
                            ▼                                           ▼
┌──────────────────────────────────────────────┐       ┌─────────────────────────────────────────────────┐
│          MAIN AGENT (main_agent.py)          │       │         ENGINE MANAGER (engine_manager.py)      │
│  • request_timeout=30, max_retries=2         │       │  • Auto-Pause/Resume via ConnectivityMonitor    │
│  • LangGraph ReAct Agent Loop                │       │  • Background Thread Coordination & Execution   │
│  • Groq LLM (openai/gpt-oss-120b)            │       │  • Real-time SSE Event Queues (engine_progress) │
│  • SQLDatabaseToolkit (read-only, schema)     │       │  • Cooperative Thread Interruption & Pause/Stop │
│  • Token-Optimized query_database Tool        │       └────────────────────────┬────────────────────────┘
│  • HITL Tool Interruption & Approval Gate    │
└───────────────────────────┬──────────────────┘
                            │                                                   │
                            ▼                                                   ▼
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                      LANGGRAPH RECON PIPELINES                                         │
│  ┌───────────────────────────────────┐ ┌────────────────────────────────┐ ┌───────────────────────────┐  │
│  │     Engine_query_input.py         │ │      Engine_ip_input.py        │ │    Engine_cve_input.py    │  │
│  │ Natural Language Target Discovery │ │ Direct IP Reconnaissance       │ │ Pure Vulnerability        │  │
│  │ Shodan Dorking -> Active Scans    │ │ Shodan Passive + 9-Phase Nmap  │ │ Research & Enrichment    │  │
│  └─────────────────┬─────────────────┘ └───────────────┬────────────────┘ └─────────────┬─────────────┘  │
└────────────────────┼───────────────────────────────────┼────────────────────────────────┼────────────────┘
                     ▼                                   ▼                                ▼
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                        COLLECTION & ENRICHMENT                                         │
│  • query_gen_ai: Groq-powered natural language to Shodan search query generator                       │
│  • def_Shodan: Playwright Chromium authenticated scraper, cookie session pool, and diffing engine      │
│  • def_nmap: 9-Phase full-spectrum Nmap engine with per-phase state checkpointing & ACK firewall audit │
│  • cve_extractor: Regex and banner normalization for multi-port CVE extraction                        │
│  • cve_mapper: Multi-source OSINT enrichment via NVD + CVE.org + EPSS + CISA KEV + OSV + Exploit-DB    │
└───────────────────────────────────────────────────┬────────────────────────────────────────────────────┘
                                                    │
                                                    ▼
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                       POSTGRESQL DATABASE (cti_db)                                     │
│  • CTI Intelligence: hosts, scans, ports, vulnerabilities, technologies, cve_details,                 │
│    cve_affected_products (CPEs), cve_analysis                                                         │
│  • OSINT Analysis: cve_analysis (walkthroughs, mitigations, detection, EPSS/KEV data)                 │
│  • Checkpoints: nmap_scan_checkpoints, checkpoints, checkpoint_blobs, checkpoint_writes                │
│  • Chat & Session State: chat_messages, tool_calls                                                     │
└────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## Core Engines & Pipelines

### 1. Natural Language Query Engine (`Engine_query_input.py`)

Executes the full reconnaissance lifecycle starting from an analytical query:

1. **Query Generation (`query_gen`)**: Groq LLM parses the user prompt into valid Shodan search dorks (e.g., `product:Apache country:IN`).
2. **IP Discovery (`get_ip`)**: Playwright navigates Shodan search results to extract target IP addresses.
3. **Parallel Scanning (`process_all_ips`)**: Concurrently launches Shodan host page data fetching and the 9-phase Nmap scanner.
4. **CVE Extraction (`extract_cves`)**: Aggregates service banners and outputs to identify mentioned CVE IDs.
5. **Vulnerability Enrichment (`cve_mapper`)**: Fetches NVD CVSS scores and enriches each CVE in parallel with EPSS scores, CISA KEV status, CVE.org data, OSV.dev package info, and exploit references.
6. **Summary Generation (`summary`)**: Compiles intelligence into structured database records and returns a concise executive summary.

### 2. Direct IP Scanner Engine (`Engine_ip_input.py`)

Bypasses query generation when the analyst already has target IP addresses:

- Deduplicates and normalizes target IPv4 addresses.
- Executes parallel Shodan host extraction and the 9-phase Nmap scanner.
- Performs CVE extraction, NVD querying, and OSINT threat enrichment.

### 3. CVE Research Engine (`Engine_cve_input.py`)

Used for targeted vulnerability research:

- Accepts a list of CVE IDs (e.g., `CVE-2024-21626`, `CVE-2023-38606`).
- Queries the NIST NVD API for CVSS base scores, CWE categorization, and CPE affected products.
- Enriches CVEs from multiple OSINT sources (EPSS, KEV, CVE.org, OSV.dev, Exploit-DB) with parallel fetching and per-source rate limiting.

---

## AI Agent & Human-in-the-Loop

The agent is implemented using **LangGraph ReAct** architecture in [`Backend/main_agent.py`](file:///c:/Users/jassi/OneDrive/Documents/CTI_V2/Backend/main_agent.py):

- **Database-First Routing**: The agent always checks the local PostgreSQL database before launching any scan engine, presenting existing results immediately and only suggesting scans when data is missing or stale.
- **Prebuilt SQL Toolkit**: Uses LangChain's `SQLDatabaseToolkit` for schema exploration (`sql_db_list_tables`, `sql_db_schema`) plus a custom `query_database` tool for token-optimized SQL execution. The database connection is enforced read-only at the PostgreSQL level.
- **Token-Optimized Results**: The `query_database` tool returns only a compact summary to the LLM (row count + column names) while embedding full results as base64-encoded JSON in the tool output. `stream_agent` extracts this data and emits a separate `db_results` SSE event directly to the frontend, where it renders as a styled interactive table — keeping the LLM context small and avoiding rate limit errors.
- **Human-in-the-Loop Interrupts**: Starting a network scan is an active operation. The agent raises an `interrupt(...)` before executing `scan_natural_language_query`, `scan_ip_list`, or `scan_cve_list`.
- **Approval Cards**: The frontend receives a `tool_approval` SSE event and presents the user with an authorization card displaying the tool name and exact parameters.
- **Resume & Execution**: Clicking **Accept** issues a `POST /api/chats/{thread_id}/approve`, resuming LangGraph state via `PostgresSaver` checkpointer and launching the engine in a background thread.
- **14-Day Scan Freshness**: The `get_ip_info` (Shodan) and `nmap_scanner` modules automatically check scan timestamps and skip IPs scanned within the last 14 days. The agent informs users when their target data is fresh.

---

## Deep Reconnaissance & Scanning

### 9-Phase Nmap Engine

Located in [`Backend/def_nmap/nmap_scanner.py`](file:///c:/Users/jassi/OneDrive/Documents/CTI_V2/Backend/def_nmap/nmap_scanner.py):

| Phase       | Name                   | Arguments / Description                                                                |
| ----------- | ---------------------- | -------------------------------------------------------------------------------------- |
| **1** | Fast TCP Discovery     | `-sS -T4 -p 1-65535 --open --reason` (all 65535 ports)                               |
| **2** | Service & OS Detection | `-sV --version-intensity 5 -sC -O -T4 --traceroute` on open ports                    |
| **3** | UDP Scan               | `-sU -sV -T4 --top-ports 500 --version-intensity 0 --open`                           |
| **4** | Vulnerability Scripts  | `-sV -T4 --script vuln,vulners` on discovered ports                                  |
| **5** | NSE Enumeration        | 64 targeted NSE scripts (SSL ciphers, heartbleed, HTTP headers, WAF, robots, SMB, SSH) |
| **6** | GeoIP & WHOIS          | `-sn --script ip-geolocation-geoplugin,whois-ip,dns-brute,fcrdns`                    |
| **7** | Firewall Detection     | `-sA -T4` (TCP ACK scan to identify stateful firewalls & filtered ports)             |
| **8** | IP Protocol Scan       | `-sO -T4` (discovers supported layer-4 protocols: ICMP, IGMP, TCP, UDP, GRE, ESP)    |
| **9** | SCTP Scan              | `-sY -T4 --top-ports 100 --open` (identifies telecom & signaling interfaces)         |

Every phase writes its progress to `nmap_scan_checkpoints`. If a scan is stopped or interrupted, resumption automatically skips already completed phases.

### Shodan Web Scraping Automation

Located in [`Backend/def_Shodan/`](file:///c:/Users/jassi/OneDrive/Documents/CTI_V2/Backend/def_Shodan/):

- Uses Playwright Chromium automation to interact with Shodan web interfaces.
- Stores authenticated sessions in `shodan_cookies.json` to eliminate repeated logins.
- Detects database `last_seen` timestamps and performs lightweight diff checks to avoid redundant scraping.

### Multi-Source CVE Mapping (NVD + OSINT)

Located in [`Backend/cve_maper/`](file:///c:/Users/jassi/OneDrive/Documents/CTI_V2/Backend/cve_maper/):

- **NIST NVD API**: Queries official CVSS metrics (v2/v3.1/v4), CWE taxonomies, severity vectors, and CPE configurations.
- **OSINT Enrichment Pipeline** (all fetched in parallel per CVE with per-source rate limiters):
  - **CVE.org**: CNA descriptions, workarounds, and solutions from MITRE's CVE database.
  - **FIRST EPSS**: Exploit Prediction Scoring System — probability of exploitation in the next 30 days.
  - **CISA KEV**: Known Exploited Vulnerabilities catalog — active exploitation status, remediation deadlines, ransomware usage.
  - **OSV.dev**: Open-source affected packages with version ranges and ecosystems.
  - **Exploit-DB**: Exploit reference extraction from NVD reference URLs and known exploit domains.

---

## Web Applications & UI

The frontend is located in [`Frontend/Chatbot/`](file:///c:/Users/jassi/OneDrive/Documents/CTI_V2/Frontend/Chatbot/) (see [Frontend Documentation](file:///c:/Users/jassi/OneDrive/Documents/CTI_V2/Frontend/Chatbot/README.md) for full design guide):

### 1. AI Threat Analyst Chat (`/` & `/chat`)

- **Real-Time Token Streaming**: Agent thoughts and execution steps stream via Server-Sent Events (SSE) with GFM Markdown formatting.
- **Tool Use Indicators**: Modern chatbot-style collapsible tool execution blocks showing which tools the agent is using (e.g., "Listed tables ✓", "Reading table schema ✓", "Queried database ✓") with running spinners and completion checkmarks.
- **Query Results Table**: Database query results render as a styled, collapsible table card (`QueryResultsTable`) with SQL preview, sticky column headers, alternating row colors, and horizontal scroll — data is streamed directly from the backend, never passing through the LLM.
- **Human-in-the-Loop Cards**: Interactive authorization cards when the agent proposes active scans (`scan_natural_language_query`, `scan_ip_list`, `scan_cve_list`).
- **Live Recon Engine Panel**: Visualizes pipeline stages (`Query Gen`, `IP Discovery`, `Parallel Scanning`, `CVE Extraction`, `NVD + OSINT Enrichment`, `Summary`) with per-phase Nmap status badges and pause/resume/stop buttons.
- **Chat History Sidebar**: Persistent conversation switcher with thread creation, deletion, and local storage synchronization.

### 2. Threat Search Engine (`/search`)

- **43-Filter Shodan Search Engine**: Full query parser matching Shodan filter syntax across local PostgreSQL data:
  - **General & Network**: `ip`, `net`, `port`, `asn`, `org`, `isp`, `hostname`, `has_ipv6`, `all`
  - **Geographic**: `country`, `city`, `state`, `region`
  - **Software & Device**: `product`, `version`, `os`, `cpe`, `tag`, `hash`
  - **Vulnerability & Security**: `vuln`, `has_vuln`, `has_ssl`, `has_screenshot` — the `vuln:CVE-XXXX-XXXXX` filter directly redirects to the CVE detail page (`/cve/:cveId`) instead of searching hosts.
  - **HTTP & Web-Server**: `http.component`, `http.component_category`, `http.title`, `http.status`, `http.waf`
  - **SSL/TLS & Certificate**: `ssl`, `ssl.version`, `ssl.cert.subject.cn`, `ssl.cert.issuer.cn`, `ssl.ja3s`
  - **SSH**: `ssh.fingerprint`
- **Dynamic Facets Sidebar**: Real-time aggregations for Top Countries, Top Open Ports, and Top Organizations.
- **Interactive Preset Chips**: Quick one-click filters for common searches (`port:22`, `port:80`, `port:443`, `has_vuln:true`, `has_ssl:true`, `product:openssh`).
- **Host Intelligence Cards**: Clean result cards displaying IP address, geographic location, ASN/ISP, open port chips with service names, CVE count badges, and pagination.

### 3. Host Intelligence Page (`/ip/:ip`)

- **Hero Host Header**: IP address with copy button, reverse PTR hostnames, source presence badges (`Shodan` / `Nmap`), scan count, total CVEs, physical coordinates (`lat/lon`, postal, region), organization, ASN, OS, and Shodan tags.
- **Tabbed Inspection Framework** (`?tab=all|shodan|nmap|vulns|timeline`):
  - **Shodan Passive Recon**: Observation dates, `security.txt` responsible disclosure contact card, categorized web technology badges (frameworks, web servers), and banners.
  - **Nmap Active Scanner**: Execution CLI command, uptime & TCP predictability, OS detection accuracy bars, traceroute network hops, and advanced NSE scripts:
    - **ACK Firewall Posture (Phase 6)**: Evaluates whether the host is behind a stateful packet-filtering firewall (`Likely Firewalled` vs `Unfiltered`) with filtered ports count and ACK probe response breakdown.
    - **DNS Reconnaissance**: Subdomain brute-forcing, PTR reverse lookup, and DNS zone transfer test results.
    - **SSH Intelligence**: Host key fingerprints, allowed authentication methods, and supported ciphers/KEX/MAC algorithms.
    - **SMB & Active Directory**: Domain name, forest, workgroup, exact OS build, and target system clock.
    - **Layer-3/4 IP Protocols**: Discovered protocol support (ICMP, IGMP, GRE, ESP, AH).
    - **Network Whois**: Registrant organization, CIDR blocks, and ASN records.
    - **SSL/TLS Certificate Inspector**: Subject CN, Issuer, validity range (with EXPIRED tags), SAN domains, and SHA-1 fingerprint.
    - **HTTP Security Headers Audit**: Validated headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options) and flagged missing defensive headers.
  - **Aggregated Vulnerabilities Tab**: Severity filterable (Critical, High, Medium, Low) CVE list with CVSS vectors, summaries, affected port badges, and discovery source tags.
  - **Scan Timeline Tab**: Historical snapshots showing each scan date, source engine, and per-port observation timestamps.

### 4. Vulnerability Intelligence Page (`/cve/:cveId`)

- **Comprehensive CVE Overview**: Executive title, CVSS v2/v3.1 base score, severity badge, attack vector metrics grid, and full CVSS vector string with copy button.
- **Affected Local Assets & Scanned Hosts Card**:
  - Automatically correlates the vulnerability with your local scanned hosts in PostgreSQL.
  - Displays host IP (clickable link to `/ip/:ip`), vulnerable port/protocol, discovery source (`nmap` / `shodan`), and direct action button *"View Host Intelligence →"*.
  - Displays a clean green reassurance badge when no local assets are affected.
- **Weakness Taxonomy (CWE)**: Official MITRE CWE identifier, title, and link.
- **Threat & Exploit Telemetry**: CISA KEV exploitation status, EPSS exploit probability scores, public exploit/PoC availability, and Exploit-DB/GitHub references.
- **Technical Walkthrough & Mitigations**: Step-by-step vulnerability walkthrough, verified remediation checklist, and detection recommendations.
- **Affected Products (CPE)**: Filterable table of affected vendor software and versions from NIST NVD.
- **Raw Payloads Viewer**: Collapsible JSON inspector for underlying NVD and AI response payloads.

### 5. Cyberpunk 404 Error Page (`*`)

- Terminal-inspired route fallback with automated redirection controls.

---

## API Reference

The FastAPI backend runs at `http://localhost:8000` ([`Backend/api_server.py`](file:///c:/Users/jassi/OneDrive/Documents/CTI_V2/Backend/api_server.py)). Interactive OpenAPI documentation is available at `http://localhost:8000/docs`.

### Chat & AI Agent Endpoints (7)

| Method     | Endpoint                           | Description                                                                  |
| ---------- | ---------------------------------- | ---------------------------------------------------------------------------- |
| `POST`   | `/api/chats/new`                 | Creates a new chat session thread.                                           |
| `GET`    | `/api/chats`                     | Lists all chat session histories with preview messages.                      |
| `GET`    | `/api/chats/{thread_id}`         | Retrieves all messages, message indices, and tool states for a conversation. |
| `DELETE` | `/api/chats/{thread_id}`         | Deletes a conversation and clears associated tool calls.                     |
| `POST`   | `/api/chats/{thread_id}/message` | Sends user prompt and streams LLM tokens and tool calls via SSE.             |
| `POST`   | `/api/chats/{thread_id}/approve` | Submits Human-in-the-Loop authorization decision (`{"action": "accept"       |
| `POST`   | `/api/chats/{thread_id}/stop`    | Cancels an ongoing agent reasoning stream.                                   |

### Engine Lifecycle & Streaming Endpoints (4)

| Method   | Endpoint                                  | Description                                                                        |
| -------- | ----------------------------------------- | ---------------------------------------------------------------------------------- |
| `GET`  | `/api/engine/{engine_thread_id}/stream` | Server-Sent Events (SSE) stream for real-time progress events of a running engine. |
| `POST` | `/api/engine/{engine_thread_id}/stop`   | Pauses/stops a running background engine cooperatively.                            |
| `POST` | `/api/engine/{engine_thread_id}/resume` | Resumes a paused engine from its latest phase checkpoint.                          |
| `GET`  | `/api/chats/{thread_id}/engines`        | Lists running and paused scanning engines associated with a chat.                  |

### Threat Search & OSINT Intelligence Endpoints (4)

| Method  | Endpoint                        | Description                                                                                                    |
| ------- | ------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| `GET` | `/api/search/filters`         | Returns all 43 supported Shodan search filters grouped by category.                                            |
| `GET` | `/api/search`                 | Queries local database using Shodan filter syntax (`?q=...&page=1&page_size=20`).                            |
| `GET` | `/api/search/ip/{ip_address}` | Retrieves full host intelligence (Shodan passive, Nmap active, ACK firewall, SSL, CVEs).                       |
| `GET` | `/api/search/cve/{cve_id}`    | Retrieves full NVD metrics, CPEs, OSINT analysis, EPSS score, KEV status, and **affected local assets**. |

### System & Health Endpoints (3)

| Method  | Endpoint               | Description                                                              |
| ------- | ---------------------- | ------------------------------------------------------------------------ |
| `GET` | `/api/stats`         | Returns database statistics (total hosts, scans, ports, CVEs).           |
| `GET` | `/api/health`        | Health check endpoint returning system status and database connectivity. |
| `GET` | `/api/connectivity`  | Returns current internet connectivity status (`online` / `offline`) and auto-paused engine states. |

---

## Database Architecture

Data is stored in PostgreSQL (`cti_db`). Tables are initialized automatically on startup by [`db_manager.py`](file:///c:/Users/jassi/OneDrive/Documents/CTI_V2/Backend/db_manager.py) and [`chat_persistence.py`](file:///c:/Users/jassi/OneDrive/Documents/CTI_V2/Backend/chat_persistence.py):

### CTI Reconnaissance Tables (9 tables)

1. **`hosts`**: Central inventory of scanned IPs (`ip` INET UNIQUE, `country`, `city`, `organization`, `isp`, `asn`, `os`, `tags` JSONB, `first_seen`, `last_updated`). Indexes on `ip`, `country`, `asn`, `organization`, `tags` (GIN).
2. **`scans`**: Historical scan snapshots per host (`host_id` FK, `source`, `source_last_seen` DATE, `scraped_at`, `raw_data` JSONB, `metadata` JSONB). Indexes on `host_id`, `source`, `scraped_at` DESC, deduplication unique on `(host_id, source, source_last_seen)`.
3. **`ports`**: Discovered ports, services, and banners (`scan_id` FK, `port_number`, `protocol` DEFAULT 'tcp', `state` DEFAULT 'open', `service`, `version`, `http_title`, `banner`, `timestamp` DATE, `extra` JSONB). Indexes on `scan_id`, `port_number`, `service`.
4. **`vulnerabilities`**: CVEs discovered on specific ports (`port_id` FK, `cve_id`, `cvss` FLOAT, `cvss_vector`, `summary`). Indexes on `port_id`, `cve_id`, `cvss` DESC.
5. **`technologies`**: Detected web technologies and libraries (`scan_id` FK, `category`, `name`, `version`). Indexes on `scan_id`, `name`.
6. **`cve_details`**: Normalized NIST NVD intelligence (`cve_id` UNIQUE, `description`, `cwe_id`, `cwe_name`, `cvss_version`, `cvss_vector`, `attack_vector`, `attack_complexity`, `privileges_required`, `user_interaction`, `scope`, `confidentiality_impact`, `integrity_impact`, `availability_impact`, `base_score` FLOAT, `severity`, `exploit_available` BOOLEAN, `epss_score` FLOAT, `epss_percentile` FLOAT, `kev_listed` BOOLEAN, `published_date`, `last_modified_date`, `reference_urls` JSONB, `nvd_raw` JSONB). Indexes on `cve_id`, `severity`, `base_score` DESC.
7. **`cve_affected_products`**: CPE hardware/software configurations from NVD (`cve_detail_id` FK, `vendor`, `product`, `version`, `affected_platform`). Indexes on `cve_detail_id`, `vendor`, `product`.
8. **`cve_analysis`**: OSINT-derived threat analyses (`cve_detail_id` FK UNIQUE, `title`, `exploitation_info` JSONB (EPSS, KEV, exploit sources), `mitigations` JSONB, `detection_recommendations` JSONB, `vulnerability_walkthrough` JSONB, `osint_references` JSONB (OSINT source references), `enrichment_raw` JSONB (full OSINT data), `analyzed_at`). Index on `cve_detail_id`.
9. **`nmap_scan_checkpoints`**: Per-phase state checkpoints for 9-phase Nmap scanner (`ip` INET, `engine_thread_id`, `last_phase` INT, `state_data` JSONB, `updated_at`, UNIQUE on `(ip, engine_thread_id)`). Index on `ip`.

### Chat & Agent Persistence Tables (3 tables)

10. **`chat_messages`**: Chat conversation history with token-level streaming persistence (`thread_id`, `role` user/assistant, `content`, `message_index`, `is_complete` BOOLEAN, `created_at`, `updated_at`). Index on `(thread_id, message_index)`.
11. **`tool_calls`**: Engine invocation tracking with live progress JSONB (`thread_id`, `tool_call_id` UNIQUE, `tool_name`, `engine_thread_id`, `input_data` JSONB, `status` running/paused/done/error, `progress` JSONB, `result_summary`, `message_index`, `created_at`, `updated_at`). Indexes on `(thread_id, created_at DESC)`, `tool_call_id`.
12. **LangGraph Checkpoint Tables** (`checkpoints`, `checkpoint_blobs`, `checkpoint_writes`): Internal state tables managed by `PostgresSaver` for LangGraph ReAct agent and engine state persistence.

---

## Prerequisites

Before setting up CTI_V2, ensure the following software is installed on your system:

| Software | Version | Purpose | Install Guide |
|---|---|---|---|
| **Python** | ≥ 3.14 | Backend runtime | [python.org/downloads](https://www.python.org/downloads/) |
| **uv** | Latest | Python package & venv manager | [docs.astral.sh/uv](https://docs.astral.sh/uv/) |
| **Node.js** | ≥ 18.0 | Frontend runtime (React/Vite) | [nodejs.org](https://nodejs.org/) |
| **PostgreSQL** | ≥ 16 | Database for CTI data & checkpoints | [postgresql.org/download](https://www.postgresql.org/download/) |
| **Nmap** | Latest | Network port scanner | [nmap.org/download](https://nmap.org/download) |

> [!IMPORTANT]
> **Nmap** must be added to your system `PATH` so it can be invoked from the terminal. On Windows, the Nmap installer offers to add it automatically — make sure that option is checked.

### API Keys (Free)

You'll need API keys for the AI agent and vulnerability enrichment. All are free:

| Key | Required? | Where to Get It |
|---|---|---|
| **Groq API Key** | ✅ Required | [console.groq.com](https://console.groq.com) — powers the AI ReAct agent & query generation |
| **NIST NVD API Key** | ⚡ Recommended | [nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key) — raises NVD rate limits from 5 → 50 req/30s |
| **Shodan Account** | ✅ Required | [account.shodan.io](https://account.shodan.io/) — free account for web scraping (no API key needed, just login credentials) |
| **LangSmith API Key** | Optional | [smith.langchain.com](https://smith.langchain.com) — trace & debug agent runs (optional but recommended for development) |

---

## Installation & Setup

### Step 1 — Clone the Repository

```bash
git clone https://github.com/jassi789012/CTI_v2.git
cd CTI_v2
```

### Step 2 — Install Python Dependencies

**Option A: Using [uv](https://docs.astral.sh/uv/) (Recommended — fast)**

```bash
uv sync
```

This reads `pyproject.toml`, creates a virtual environment in `.venv/`, and installs all dependencies in seconds.

**Option B: Using standard pip + virtualenv**

```bash
# Create and activate virtual environment
python -m venv .venv

# Windows:
.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate

# Install project with all dependencies
pip install -e .
```

### Step 3 — Install Playwright Browser

The Shodan scraping module uses Playwright Chromium for authenticated web automation. Install the browser binary:

```bash
playwright install chromium
```

> [!NOTE]
> This downloads a Chromium browser (~150 MB) that Playwright controls programmatically. It does not affect your system browsers.

### Step 4 — Set Up PostgreSQL Database

1. **Start PostgreSQL** — ensure the PostgreSQL service is running on `localhost:5432`.

2. **Create the database** — open a PostgreSQL terminal (`psql`) and run:

   ```sql
   CREATE DATABASE cti_db;
   ```

   On Windows with default install:
   ```bash
   psql -U postgres -c "CREATE DATABASE cti_db;"
   ```

> [!TIP]
> You do **not** need to create any tables manually. All 12 tables are created automatically when the backend starts for the first time via `db_manager.py` and `chat_persistence.py`.

### Step 5 — Configure Environment Variables

Copy the example configuration file and fill in your credentials:

```bash
# Copy the template
cp .env.example .env

# Windows (PowerShell):
Copy-Item .env.example .env
```

Then edit `.env` with your actual values:

```env
# ─── Shodan Credentials ──────────────────────────────────────────────────────
# Your Shodan account login (free account: https://account.shodan.io)
shodan_user=your_shodan_username
shodan_password=your_shodan_password

# ─── PostgreSQL Database ─────────────────────────────────────────────────────
PG_HOST=localhost
PG_PORT=5432
PG_DATABASE=cti_db
PG_USER=postgres
PG_PASSWORD=your_postgres_password

# ─── Groq API (AI Agent & Query Generation) ──────────────────────────────────
# Free API key: https://console.groq.com
GROQ_API_KEY=your_groq_api_key_here

# ─── NIST NVD API (CVE Enrichment) ──────────────────────────────────────────
# Free API key: https://nvd.nist.gov/developers/request-an-api-key
NIST_API_KEY=your_nist_api_key_here

# ─── LangSmith Observability (Optional) ─────────────────────────────────────
# Enables full trace logging of agent reasoning, tool calls, and engine runs
# Free account: https://smith.langchain.com
LANGCHAIN_TRACING_V2=true
LANGCHAIN_API_KEY=your_langsmith_api_key_here
LANGCHAIN_PROJECT=CTI_V2
```

> [!WARNING]
> Never commit your `.env` file to version control. It is already listed in `.gitignore`.

---

## Running the Platform

CTI_V2 requires two processes — the **backend API server** and the **frontend dev server**. Open two separate terminals:

### Terminal 1 — Start the Backend API Server

```bash
cd Backend
python api_server.py
```

You should see output like:
```
INFO:     Uvicorn running on http://localhost:8000
INFO:     Tables initialized successfully
INFO:     Connectivity monitor started
```

| URL | Description |
|---|---|
| `http://localhost:8000` | API Server |
| `http://localhost:8000/docs` | Interactive Swagger API Docs |

### Terminal 2 — Start the Frontend UI

```bash
cd Frontend/Chatbot
npm install       # only needed on first run
npm run dev
```

You should see:
```
  VITE v8.3.x  ready in Xms

  ➜  Local:   http://localhost:5173/
```

**Open `http://localhost:5173`** in your browser to access the CTI platform.

### Quick Start Checklist

After both servers are running, verify everything works:

- [ ] **Backend health**: Open `http://localhost:8000/api/health` — should return `{"status": "ok", "database": "connected"}`
- [ ] **Frontend loads**: Open `http://localhost:5173` — the AI chat interface should appear
- [ ] **Create a chat**: Click "New Chat" and ask the agent a question like *"What tables are in the database?"*
- [ ] **Check connectivity**: Open `http://localhost:8000/api/connectivity` — should return `{"is_online": true}`

### CLI Interactive Mode (Alternative)

You can also run engines or the agent directly from the command line without the web UI:

```bash
# Interactive ReAct CTI Agent (chat in terminal):
python Backend/main_agent.py

# Run Natural Language Query Engine:
python Backend/Engine_query_input.py

# Run Direct IP Scanning Engine:
python Backend/Engine_ip_input.py

# Run CVE Research Engine:
python Backend/Engine_cve_input.py

# Verify Database Connection & Tables:
python Backend/db_manager.py
```

---

## Project Directory Structure

```
CTI_V2/
├── .env                              # Environment configuration (credentials, DB)
├── .env.example                      # Sample configuration template
├── pyproject.toml                    # Python project configuration & dependencies
├── uv.lock                           # Locked dependency resolution
├── README.md                         # Platform root documentation
│
├── Backend/                          # Python FastAPI & LangGraph backend
│   ├── README.md                     # Backend modular documentation
│   ├── api_server.py                 # FastAPI REST (18 endpoints) and SSE streaming server
│   ├── main_agent.py                 # LangGraph ReAct agent with HITL approval
│   ├── engine_manager.py             # Background engine lifecycle manager
│   ├── connectivity_monitor.py       # Internet connectivity monitor (auto pause/resume engines)
│   ├── engine_progress.py            # Real-time progress queues & cancel events
│   ├── db_manager.py                 # Core CTI PostgreSQL schema (9 tables) & query logic
│   ├── chat_persistence.py           # Chat history & tool call tracking (3 tables)
│   ├── cve_extractor.py              # Service banner & output CVE extractor
│   │
│   ├── Engine_query_input.py         # Full Natural Language Query LangGraph engine
│   ├── Engine_ip_input.py            # Targeted IP List LangGraph engine
│   ├── Engine_cve_input.py           # CVE Research & Enrichment LangGraph engine
│   │
│   ├── def_Shodan/                   # Shodan automation module
│   │   ├── get_ip.py                 # Shodan query search & IP discovery
│   │   ├── get_ip_info.py            # Shodan host page scraper & diff engine
│   │   └── shodan_cookies.json       # Cached authenticated browser cookies
│   │
│   ├── def_nmap/                     # Nmap reconnaissance module
│   │   └── nmap_scanner.py           # 9-Phase full-spectrum scanner with checkpoints
│   │
│   ├── cve_maper/                    # Multi-source OSINT vulnerability enrichment
│   │   └── cve_mapper.py             # NVD + OSINT enrichment (EPSS, KEV, CVE.org, OSV, Exploit-DB)
│   │
│   └── query_gen/                    # AI query generation module
│       └── query_gen_ai.py           # Groq LLM Shodan dork generator
│
└── Frontend/
    └── Chatbot/                      # React 19 + Vite Frontend Application
        ├── README.md                 # Frontend design system & routes documentation
        ├── src/
        │   ├── App.jsx               # AI Chat interface, live engine panel, HITL modal
        │   ├── App.css               # Chat styling, animations, cyberpunk theme
        │   ├── SearchPage.css        # Scoped stylesheet for search & intelligence views
        │   ├── index.css             # Base styles & CSS design tokens
        │   ├── main.jsx              # React DOM entry point & Router configuration
        │   │
        │   └── pages/                # Modular page views
        │       ├── SearchPage.jsx    # 43-Filter Shodan threat search & facet aggregations
        │       ├── IpDetailPage.jsx  # Deep host inspection (Nmap + Shodan + ACK firewall)
        │       ├── CveDetailPage.jsx # CVE telemetry, EPSS/KEV data & local affected assets
        │       └── NotFoundPage.jsx  # Cyberpunk-styled 404 error page
        │
        ├── package.json              # Frontend dependencies & scripts
        └── vite.config.js            # Vite configuration & proxy settings
```

---

## Ethics & Disclaimer

> [!WARNING]
> **CTI_V2** is developed strictly for **authorized penetration testing, defensive threat intelligence, academic research, and educational purposes**.
> Scanning networks, hosts, or systems without explicit prior authorization from the system owners may violate national and international computer fraud laws. The authors and contributors assume no liability for misuse or damage caused by this software. Always act in compliance with applicable laws and rules of engagement.

---

## License & Author

- **Author**: **jassi789012** ([jassi789012singh@gmail.com](mailto:jassi789012singh@gmail.com))
- **Repository**: [https://github.com/jassi789012/CTI_v2](https://github.com/jassi789012/CTI_v2)
