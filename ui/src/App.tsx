import React, { useState, useEffect, useMemo, useRef } from "react";
import { Shield, Search, X, Database, Globe, AlertTriangle, Grid, CheckCircle, Layers, Radio, Camera, Server, Monitor, Cpu, Wifi, Lock, Activity, ChevronRight, Zap, CreditCard, MessageSquare, Share2, FileText, Bug, Eye, Terminal, Filter, LayoutGrid, MapPin, List, Box, Hexagon, BarChart3, PieChart as PieIcon, Radar, AlertOctagon, Table, ExternalLink, Calendar, Users, Hash, Loader2, ArrowUpRight, Download, Printer, FileCheck, Train, Play, StopCircle, RefreshCw, FileCode, Skull, Target, Fingerprint, Link as LinkIcon, Network, Settings } from "lucide-react";
import { motion, AnimatePresence } from "framer-motion";
import { MapContainer, TileLayer, Marker, Polyline } from "react-leaflet";
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip as RechartsTooltip, ResponsiveContainer, BarChart, Bar, PieChart, Pie, Cell, Sector, RadarChart, PolarGrid, PolarAngleAxis, PolarRadiusAxis, Radar as RechartsRadar, Legend, ReferenceLine, LineChart, Line } from "recharts";
import L from "leaflet";
import clsx from "clsx";

// --- API ENDPOINTS (From RKHv7) ---
const API = {
  CISA: "/.netlify/functions/cisa",
  NIST: "/.netlify/functions/nist", 
  OTX: "/.netlify/functions/otx",
  VT: "/.netlify/functions/vt",
  OLLAMA: "http://localhost:11434/api/tags"
};

// --- DATA HOOK (From RKHv7) ---
const useThreatIntelligence = () => {
    const [threats, setThreats] = useState([]);
    const [iocs, setIocs] = useState([]);
    const [malware, setMalware] = useState([]);
    const [status, setStatus] = useState({ cisa: "checking", nist: "checking", otx: "checking", vt: "checking", ai: "checking" });
    const [loading, setLoading] = useState(true);

    const getNistDates = () => {
        const end = new Date();
        const start = new Date();
        start.setDate(end.getDate() - 120);
        return { start: start.toISOString().replace(/\.\d{3}Z$/, ".000"), end: end.toISOString().replace(/\.\d{3}Z$/, ".000") };
    };

    const fetchWithTimeout = async (resource, options = {}) => {
        const { timeout = 25000 } = options;
        const controller = new AbortController();
        const id = setTimeout(() => controller.abort(), timeout);
        try {
            const response = await fetch(resource, { ...options, signal: controller.signal });
            clearTimeout(id);
            return response;
        } catch (error) {
            clearTimeout(id);
            throw error;
        }
    };

    const fetchData = async () => {
        // We will blend live data with static data later, so we start with empty arrays here
        let allThreats = [], allIocs = [], allMalware = [];
        setStatus({ cisa: "checking", nist: "checking", otx: "checking", vt: "checking", ai: "checking" });

        // 1. CISA
        const pCisa = fetchWithTimeout(API.CISA).then(async res => {
            if(!res.ok) throw new Error();
            const data = await res.json();
            const sorted = data.vulnerabilities.sort((a,b) => new Date(b.dateAdded) - new Date(a.dateAdded));
            allThreats.push(...sorted.slice(0, 30).map(v => ({
                id: v.cveID, n: v.vulnerabilityName, risk: "CRITICAL", desc: v.shortDescription, cve: v.cveID, source: "CISA", author: "CISA", date: v.dateAdded, tags: ["Exploited", "KEV"], meta: v, indicators: 120, confidence: "99%", last_seen: v.dateAdded, tlp: "WHITE"
            })));
            setStatus(p => ({...p, cisa: "online"}));
        }).catch(() => setStatus(p => ({...p, cisa: "error"})));

        // 2. NIST
        const fetchNist = async (attempts = 2) => {
            try {
                const { start, end } = getNistDates();
                const res = await fetchWithTimeout(`${API.NIST}?pubStartDate=${start}&pubEndDate=${end}&resultsPerPage=30`, { timeout: 30000 });
                if(!res.ok) throw new Error();
                const data = await res.json();
                return data.vulnerabilities.map(v => {
                    const cve = v.cve;
                    const score = cve.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore || 0;
                    return {
                        id: cve.id, n: (cve.descriptions?.[0]?.value || "No Desc").slice(0, 80)+"...", 
                        risk: score >= 9 ? "CRITICAL" : (score >= 7 ? "HIGH" : "MEDIUM"), 
                        desc: cve.descriptions?.[0]?.value, cve: cve.id, source: "NIST", author: "NIST NVD", date: cve.published.split("T")[0], meta: cve,
                        indicators: 0, confidence: "90%", last_seen: cve.published.split("T")[0], tlp: "WHITE"
                    };
                });
            } catch (e) { if(attempts>1) return await fetchNist(attempts-1); throw e; }
        };
        const pNist = fetchNist().then(items => {
            allThreats.push(...items);
            setStatus(p => ({...p, nist: "online"}));
        }).catch(() => setStatus(p => ({...p, nist: "error"})));

        // 3. OTX
        const pOtx = fetch(API.OTX).then(async res => {
            if(!res.ok) throw new Error();
            const data = await res.json();
            const pulses = data.results || [];
            allThreats.push(...pulses.map(p => ({ 
                id: "OTX-"+p.id, n: p.name, risk: "HIGH", desc: p.description || "No description provided.", source: "OTX", author: p.author_name, date: p.modified.split("T")[0], meta: p, 
                indicators: p.indicator_count, confidence: "Medium", last_seen: p.modified.split("T")[0], tlp: p.TLP || "AMBER", cve: "N/A"
            })));
            allIocs.push(...pulses.slice(0,25).map(p => ({ 
                id: `IOC-${p.id}`, value: p.name, type: "Campaign", tag: "OTX Pulse", threat: p.name, confidence: "High", source: "OTX", seen: p.modified.split("T")[0], country: "N/A", meta: p 
            })));
            setStatus(p => ({...p, otx: "online"}));
        }).catch(() => setStatus(p => ({...p, otx: "error"})));

        // 4. VT
        const pVt = fetch(API.VT).then(async res => {
            if(!res.ok) throw new Error();
            const data = await res.json();
            allMalware.push(...data.data.map(f => ({
                id: f.id, name: f.attributes.meaningful_name || "Unknown", type: f.attributes.type_description, 
                hash: f.attributes.sha256, score: f.attributes.last_analysis_stats.malicious + "/90", source: "VT", 
                date: new Date(f.attributes.last_submission_date * 1000).toISOString().split("T")[0], risk: "CRITICAL", meta: f,
                family: f.attributes.type_tag || "Malware", status: "Active", detected: new Date(f.attributes.last_submission_date * 1000).toISOString().split("T")[0], path: "N/A", author: "VirusTotal", confidence: "100%"
            })));
            setStatus(p => ({...p, vt: "online"}));
        }).catch(() => setStatus(p => ({...p, vt: "error"})));

        // 5. AI
        const pAi = fetch(API.OLLAMA).then(res => setStatus(p => ({...p, ai: res.ok?"online":"offline"})))
                    .catch(() => setStatus(p => ({...p, ai: "offline"})));

        await Promise.allSettled([pCisa, pNist, pOtx, pVt, pAi]);
        
        // Remove duplicates
        const uniqueThreats = Array.from(new Map(allThreats.map(item => [item.id, item])).values());
        
        setThreats(uniqueThreats);
        setIocs(allIocs);
        setMalware(allMalware);
        setLoading(false);
    };

    useEffect(() => { fetchData(); }, []);
    return { threats, iocs, malware, status, loading, refetch: fetchData };
};

// --- GLOBAL DATA ENGINE (Preserved from v2, used as fallback/mix) ---
const STATIONS_GEO = {
  "Lusail QNB": [25.4200, 51.4900], "Qatar University": [25.3780, 51.4920], "Legtaifiya": [25.3650, 51.5180], "Katara": [25.3560, 51.5240], "Al Qassar": [25.3430, 51.5220], "DECC": [25.3260, 51.5270],
  "West Bay": [25.3200, 51.5230], "Corniche": [25.2960, 51.5180], "Al Bidda": [25.2920, 51.5160], "Msheireb": [25.2856, 51.5270], "Al Doha Al Jadeda": [25.2800, 51.5360], "Umm Ghawalina": [25.2750, 51.5450],
  "Al Matar": [25.2570, 51.5530], "Oqba Ibn Nafie": [25.2490, 51.5660], "Economic Zone": [25.2280, 51.5770], "Ras Bu Fontas": [25.2092, 51.5886], "Al Wakra": [25.1769, 51.6052], "Hamad Intl Airport": [25.2630, 51.6070],
  "Ras Bu Abboud": [25.2891, 51.5550], "National Museum": [25.2860, 51.5450], "Souq Waqif": [25.2870, 51.5330], "Bin Mahmoud": [25.2830, 51.5100], "Al Sadd": [25.2820, 51.4950], "Joaan": [25.2807, 51.4965],
  "Al Sudan": [25.2720, 51.4750], "Al Waab": [25.2650, 51.4650], "Sport City": [25.2600, 51.4500], "Al Aziziyah": [25.2576, 51.4441],
  "Al Mansoura": [25.2703, 51.5352], "The White Palace": [25.2950, 51.5050], "Hamad Hospital": [25.2980, 51.4980], "Al Messila": [25.3050, 51.4850], "Al Rayyan": [25.3080, 51.4700], "Al Shaqab": [25.3120, 51.4550],
  "Qatar National Library": [25.3150, 51.4420], "Education City": [25.3200, 51.4300], "Al Riffa": [25.3241, 51.3480],
  "Marina - South": [25.3680, 51.5220], "Marina - Central": [25.3730, 51.5260], "Marina - North": [25.3790, 51.5290], "Yacht Club": [25.3840, 51.5320], "Tarfat - South": [25.3880, 51.5300], 
  "Al Wessil": [25.3950, 51.5150], "Naifa": [25.4020, 51.5100], "Fox Hills - South": [25.4080, 51.5150], "Downtown Lusail": [25.4050, 51.5200], "Al Khayl Street": [25.4120, 51.5200],
  "Fox Hills - North": [25.4180, 51.5180], "Crescent Park - North": [25.4220, 51.5150], "Rawdat Lusail": [25.4250, 51.5100], "Erkiyah": [25.4200, 51.5000], "Lusail Stadium": [25.4210, 51.4950],
  "Al Yasmeen": [25.4150, 51.4980], "Tarfat - North": [25.3930, 51.5310], "Wadi": [25.3980, 51.5320], "Seef Lusail - South": [25.4030, 51.5330], "Seef Lusail - North": [25.4100, 51.5340], "ICC-ECC": [25.2119, 51.5867]
};

const LINES_COORDINATES = {
  Red: [ STATIONS_GEO["Lusail QNB"], STATIONS_GEO["Qatar University"], STATIONS_GEO["Legtaifiya"], STATIONS_GEO["Katara"], STATIONS_GEO["Al Qassar"], STATIONS_GEO["DECC"], STATIONS_GEO["West Bay"], STATIONS_GEO["Corniche"], STATIONS_GEO["Al Bidda"], STATIONS_GEO["Msheireb"], STATIONS_GEO["Al Doha Al Jadeda"], STATIONS_GEO["Umm Ghawalina"], STATIONS_GEO["Al Matar"], STATIONS_GEO["Oqba Ibn Nafie"], STATIONS_GEO["Economic Zone"], STATIONS_GEO["Ras Bu Fontas"], STATIONS_GEO["Al Wakra"] ],
  RedBranch: [ STATIONS_GEO["Oqba Ibn Nafie"], STATIONS_GEO["Hamad Intl Airport"] ],
  Gold: [ STATIONS_GEO["Ras Bu Abboud"], STATIONS_GEO["National Museum"], STATIONS_GEO["Souq Waqif"], STATIONS_GEO["Msheireb"], STATIONS_GEO["Bin Mahmoud"], STATIONS_GEO["Al Sadd"], STATIONS_GEO["Joaan"], STATIONS_GEO["Al Sudan"], STATIONS_GEO["Al Waab"], STATIONS_GEO["Sport City"], STATIONS_GEO["Al Aziziyah"] ],
  Green: [ STATIONS_GEO["Al Mansoura"], STATIONS_GEO["Msheireb"], STATIONS_GEO["The White Palace"], STATIONS_GEO["Hamad Hospital"], STATIONS_GEO["Al Messila"], STATIONS_GEO["Al Rayyan"], STATIONS_GEO["Al Shaqab"], STATIONS_GEO["Qatar National Library"], STATIONS_GEO["Education City"], STATIONS_GEO["Al Riffa"] ],
  TramOrange: [ STATIONS_GEO["Legtaifiya"], STATIONS_GEO["Marina - South"], STATIONS_GEO["Marina - Central"], STATIONS_GEO["Yacht Club"], STATIONS_GEO["Marina - North"], STATIONS_GEO["Tarfat - South"], STATIONS_GEO["Al Wessil"], STATIONS_GEO["Naifa"], STATIONS_GEO["Fox Hills - South"], STATIONS_GEO["Downtown Lusail"], STATIONS_GEO["Al Khayl Street"], STATIONS_GEO["Fox Hills - North"], STATIONS_GEO["Crescent Park - North"], STATIONS_GEO["Rawdat Lusail"], STATIONS_GEO["Erkiyah"], STATIONS_GEO["Lusail Stadium"], STATIONS_GEO["Al Yasmeen"], STATIONS_GEO["Naifa"] ],
  TramPink: [ STATIONS_GEO["Legtaifiya"], STATIONS_GEO["Marina - South"], STATIONS_GEO["Marina - Central"], STATIONS_GEO["Yacht Club"], STATIONS_GEO["Marina - North"], STATIONS_GEO["Tarfat - South"], STATIONS_GEO["Tarfat - North"], STATIONS_GEO["Wadi"], STATIONS_GEO["Seef Lusail - South"], STATIONS_GEO["Seef Lusail - North"] ]
};

// --- STATIC FALLBACK DATA (For when APIs are offline or loading) ---
const STATIC_THREATS = [
  {id: "OTX-6672", n: "MOVEit Transfer Exploit", risk: "CRITICAL", desc: "Active exploitation of CVE-2023-34362. Attackers are using this vulnerability to deploy web shells.", tags: ["SQLi", "Ransomware"], indicators: 145, tlp: "RED", references: ["AlienVault", "CISA"], cve: "CVE-2023-34362", confidence: "98%", author: "Unit 42", last_seen: "2025-01-06", source: "INTERNAL"},
  {id: "OTX-8821", n: "APT34 OilRig Campaign", risk: "HIGH", desc: "Iranian APT targeting critical infra using disguised DNS traffic.", tags: ["APT", "Espionage"], indicators: 89, tlp: "AMBER", references: ["MITRE"], cve: "N/A", confidence: "85%", author: "Mandiant", last_seen: "2024-12-28", source: "INTERNAL"},
  {id: "OTX-1102", n: "ICS Modbus Probe", risk: "HIGH", desc: "Unauthorized command injection attempts on SCADA Modbus TCP port 502.", tags: ["ICS", "Recon"], indicators: 42, tlp: "RED", references: ["Dragos"], cve: "CVE-2024-1102", confidence: "92%", author: "Dragos", last_seen: "2025-01-05", source: "INTERNAL"}
];
const STATIC_IOCS = [
  { id: "IOC-101", value: "192.168.45.22", type: "IPv4", tag: "C2 Server", threat: "APT-34", confidence: "High", seen: "2025-01-10", country: "IR", source: "INTERNAL" },
  { id: "IOC-102", value: "update-microsoft-kernel.com", type: "Domain", tag: "Phishing", threat: "Lazarus", confidence: "Critical", seen: "2025-01-09", country: "KP", source: "INTERNAL" }
];
const STATIC_MALWARE = [
  {hash: "a1b2c3d4e5f6g7h8", name: "WannaCry.Gen", type: "Ransomware", severity: "CRITICAL", family: "WannaCry", status: "Active", detected: "2025-01-02", path: "C:/Windows/System32/drivers/etc", author: "Lazarus", confidence: "100%", source: "INTERNAL"}
];

const APTS = [
  { id: "APT-34", name: "OilRig (Helix Kitten)", origin: "Iran", target: "Transport, Energy", tools: ["PoisonFrog", "Glimpse"], active: true },
  { id: "APT-38", name: "Lazarus Group", origin: "North Korea", target: "Finance, Logistics", tools: ["Manuscrypt", "Bankshot"], active: true },
  { id: "APT-29", name: "Cozy Bear", origin: "Russia", target: "Gov, Critical Infra", tools: ["Duke", "WellMess"], active: true },
  { id: "VOLT", name: "Volt Typhoon", origin: "China", target: "Comms, Transport", tools: ["Living-off-the-land"], active: true },
  { id: "SAND", name: "Sandworm", origin: "Russia", target: "ICS/SCADA", tools: ["BlackEnergy", "Industroyer"], active: true }
];

const TOP_CVES = [
  { id: "CVE-2023-34362", name: "MOVEit Transfer SQLi", score: 9.8, affected: "File Transfer" },
  { id: "CVE-2021-44228", name: "Log4Shell", score: 10.0, affected: "Java Logging" },
  { id: "CVE-2023-23397", name: "Outlook EoP", score: 9.8, affected: "Microsoft Outlook" },
  { id: "CVE-2023-4966", name: "Citrix Bleed", score: 9.4, affected: "NetScaler ADC" }
];

// --- ASSET GENERATION ---
const REAL_ASSETS = [
  {id: "eccpesstrm1", n: "eccpesstrm1.tel.metro.qr.systems", loc: "ICC-ECC", sys: "IT", type: "VM", line: "Red", status: "ONLINE", health: 98, ip: "10.10.20.15", vlan: "157_pes_prod", cluster: "Cluster ICC-ECC"},
  {id: "deccitlog1", n: "deccitlog1.tel.metro.qr.systems", loc: "DECC", sys: "DMZ", type: "Server", line: "DMZ", status: "ONLINE", health: 95, ip: "172.16.10.5", vlan: "196_it-dmz", cluster: "N/A"},
  {id: "deccpispnet1", n: "deccpispnet1.tel.metro.qr.systems", loc: "DECC", sys: "DMZ", type: "Server", line: "DMZ", status: "WARNING", health: 65, ip: "172.16.10.8", vlan: "196_it-dmz", cluster: "N/A"},
  {id: "rbidacsserv1", n: "rbidacsserv1", loc: "Al Bidda", sys: "ACS", type: "Server", line: "Red", status: "ONLINE", health: 98, ip: "192.168.50.10", vlan: "10_acs_prod", cluster: "Cluster BID"},
  {id: "rcorctvdb1", n: "rcorctvdb1", loc: "Corniche", sys: "CCTV", type: "Server", line: "Red", status: "WARNING", health: 45, ip: "192.168.60.22", vlan: "114_cctv_prod", cluster: "Cluster COR"}
];

const ASSETS = [...REAL_ASSETS];
const STATION_KEYS = Object.keys(STATIONS_GEO);

STATION_KEYS.forEach(st => {
  const existing = REAL_ASSETS.filter(a => a.loc === st).length;
  if (existing > 2) return; 
  const idBase = st.replace(/[^a-zA-Z0-9]/g, "");
  let line = "Red";
  if (["Al Aziziyah","Sport City","Al Waab","Al Sudan","Joaan","Al Sadd","Bin Mahmoud","Souq Waqif","National Museum","Ras Bu Abboud"].includes(st)) line = "Gold";
  if (["Al Mansoura","The White Palace","Hamad Hospital","Al Messila","Al Rayyan","Al Shaqab","Qatar National Library","Education City","Al Riffa"].includes(st)) line = "Green";
  if (["Al Wessil","Naifa","Fox Hills - South","Downtown Lusail","Al Khayl Street","Fox Hills - North","Crescent Park - North","Rawdat Lusail","Erkiyah","Lusail Stadium","Al Yasmeen"].includes(st)) line = "TramOrange";
  if (["Tarfat - North","Wadi","Seef Lusail - South","Seef Lusail - North"].includes(st)) line = "TramPink";
  if (["Marina - South","Marina - Central","Yacht Club","Marina - North","Tarfat - South"].includes(st)) line = "TramOrange";

  const hasThreat = (st === "Sport City");
  const SYSTEMS = ["SCADA", "CCTV", "ACS", "PAS", "AFC", "BMS", "TETRA"];
  SYSTEMS.forEach(sys => {
     const count = Math.floor(Math.random() * 5) + 3; 
     for(let i=1; i<=count; i++) {
        const isCompromised = hasThreat && Math.random() > 0.9;
        let type = "Device";
        if (sys === "SCADA") type = "Workstation";
        if (sys === "CCTV") type = "Camera";
        if (sys === "ACS") type = "Controller";
        if (sys === "DMZ") type = "Server";
        ASSETS.push({
           id: `${idBase}-${sys}-${i}`,
           n: `${sys} ${type} ${i} (${st})`,
           loc: st,
           sys: sys,
           type: type,
           line: line,
           status: isCompromised ? "WARNING" : "ONLINE",
           health: isCompromised ? 45 : 98,
           ip: `10.${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}.${i}`,
           vlan: `${sys}_prod`,
           cluster: "Procedural_Cluster"
        });
     }
  });
});

// --- ICONS & HELPERS ---
const getIconForSystem = (sys) => {
  switch(sys) {
    case "CCTV": return <Camera size={64} className="text-omega-cyan" />;
    case "SCADA": return <Activity size={64} className="text-omega-magenta" />;
    case "ACS": return <Lock size={64} className="text-omega-gold" />;
    case "TETRA": return <Wifi size={64} className="text-white" />;
    case "DMZ": return <Server size={64} className="text-red-500" />;
    case "IT": return <Monitor size={64} className="text-blue-400" />;
    case "PAS": return <Radio size={64} className="text-green-400" />;
    case "AFC": return <CreditCard size={64} className="text-yellow-400" />;
    default: return <Cpu size={64} className="text-slate-400" />;
  }
};

const HoloCard = ({ children, className, onClick }) => (
  <div onClick={onClick} className={clsx("glass-panel p-4 transition-all duration-300 hover:bg-omega-panel/80 rounded-xl", className)}>{children}</div>
);

// --- 3D FLIP COMPONENT ---
const FlipCard = ({ front, back, className }) => {
  const [isFlipped, setIsFlipped] = useState(false);
  return (
    <div className={clsx("perspective-1000 cursor-pointer group", className)} onClick={() => setIsFlipped(!isFlipped)}>
      <motion.div className="w-full h-full relative transform-style-3d transition-all duration-500" animate={{ rotateY: isFlipped ? 180 : 0 }}>
        <div className="card-face backface-hidden">{front}</div>
        <div className="card-face rotate-y-180 backface-hidden">{back}</div>
      </motion.div>
    </div>
  );
};

// --- DASHBOARD FLIP CARD (Stats) ---
const DashboardFlipCard = ({ item }) => {
  return (
    <FlipCard 
      className="w-full h-full"
      front={
        <div className="glass-panel p-5 flex flex-col justify-between bg-omega-panel border-t-2 border-t-white/10 hover:border-t-omega-cyan transition-all h-full">
            <div className="flex justify-between items-start">
               <div>
                  <div className="text-xs text-white/50 font-bold tracking-wider mb-1 group-hover:text-white transition-colors">{item.label}</div>
                  <div className={clsx("text-3xl font-black tracking-tight", item.color)}>{item.val}</div>
               </div>
               <item.icon className={clsx("opacity-50 group-hover:scale-110 transition-transform", item.color)} size={24}/>
            </div>
            <div className="text-xs font-mono text-white/40 flex items-center gap-1"><ArrowUpRight size={12}/> {item.sub}</div>
        </div>
      }
      back={
        <div className="glass-panel p-5 flex flex-col justify-between bg-omega-panel border border-omega-cyan/30 h-full">
            <div>
               <div className="text-xs text-omega-cyan font-bold tracking-wider mb-2 border-b border-white/10 pb-1">METADATA</div>
               <div className="space-y-1">
                   {item.meta.map((m, i) => (
                       <div key={i} className="flex justify-between text-xs font-mono text-white/70"><span>{m.k}</span><span className="text-white">{m.v}</span></div>
                   ))}
               </div>
            </div>
            <button onClick={(e) => { e.stopPropagation(); item.action(); }} className={clsx("w-full py-2 text-xs font-bold uppercase rounded flex items-center justify-center gap-2 text-black hover:bg-white transition-all", item.btnColor || "bg-omega-cyan")}>
               Go To {item.pageName} <ChevronRight size={12}/>
            </button>
        </div>
      }
    />
  );
};

// --- 3D ASSET CARD ---
const AssetCard = ({ asset, isFlipped, onClick }) => {
  return (
    <div className="w-full h-48 perspective-1000 cursor-pointer group z-0 hover:z-10" onClick={onClick}>
      <motion.div className="w-full h-full relative transform-style-3d transition-all duration-500" animate={{ rotateY: isFlipped ? 180 : 0 }}>
        <div className={clsx("card-face glass-card p-4 flex flex-col justify-between border-l-4 bg-black/80", asset.status==="WARNING"?"border-l-omega-magenta":"border-l-omega-cyan")}>
           <div className="flex justify-between items-start">
              <div className="text-xs text-white/50 font-mono">{asset.type}</div>
              <div className={clsx("text-[10px] font-bold px-2 py-1 rounded", asset.status==="WARNING"?"bg-red-500/20 text-red-400":"bg-green-500/20 text-green-400")}>{asset.status}</div>
           </div>
           <div className="text-center">
              <div className="flex justify-center mb-2 opacity-80 scale-75">{getIconForSystem(asset.sys)}</div>
              <div className="font-bold text-white text-sm truncate">{asset.n}</div>
           </div>
           <div className="text-xs text-white/40 font-mono text-center">{asset.ip}</div>
        </div>
        <div className="card-face p-4 flex flex-col justify-center rotate-y-180 bg-black/90 border border-omega-cyan/30 rounded-xl">
           <div className="text-xs text-omega-cyan uppercase tracking-widest mb-3 font-bold border-b border-white/10 pb-1">System Metadata</div>
           <div className="space-y-2 text-xs font-mono text-white/70">
              <div className="flex justify-between"><span>Cluster:</span><span className="text-white">{asset.cluster || "N/A"}</span></div>
              <div className="flex justify-between"><span>VLAN:</span><span className="text-white">{asset.vlan || "N/A"}</span></div>
              <div className="flex justify-between"><span>Location:</span><span className="text-white truncate max-w-[100px]">{asset.loc}</span></div>
              <div className="flex justify-between"><span>Health:</span><span className={asset.health < 70 ? "text-red-500" : "text-green-500"}>{asset.health}%</span></div>
           </div>
        </div>
      </motion.div>
    </div>
  );
};

// --- DAISY DISK ---
const renderActiveShape = (props) => {
  const { cx, cy, innerRadius, outerRadius, startAngle, endAngle, fill, payload } = props;
  return (
    <g>
      <text x={cx} y={cy} dy={-10} textAnchor="middle" fill="#fff" className="text-xl font-bold font-sans drop-shadow-md">{payload.name}</text>
      <text x={cx} y={cy} dy={20} textAnchor="middle" fill="rgba(255,255,255,0.9)" className="text-sm text-glow">{payload.type || "System"}</text>
      <Sector cx={cx} cy={cy} innerRadius={innerRadius} outerRadius={outerRadius + 8} startAngle={startAngle} endAngle={endAngle} fill={fill} stroke="#fff" strokeWidth={2} />
    </g>
  );
};

const DaisyDisk = ({ assets, mitigations, onAssetClick, onHover, isExpanded }) => {
  const [activeIndex, setActiveIndex] = useState(null);
  const outerData = useMemo(() => {
    return assets.map(a => {
      const isMitigated = mitigations[a.id];
      const isThreat = a.status === "WARNING";
      const color = isMitigated ? "#ff6600" : (isThreat ? "#ff0055" : "#21e6ff"); 
      return { name: a.n, value: 1, ...a, fill: color };
    });
  }, [assets, mitigations]);

  return (
    <div className="w-full h-full relative flex items-center justify-center">
      <ResponsiveContainer>
        <PieChart>
          <Pie data={outerData} dataKey="value" cx="50%" cy="50%" innerRadius={isExpanded ? 220 : 120} outerRadius={isExpanded ? 350 : 180} stroke="rgba(255,255,255,0.2)" strokeWidth={1} onClick={onAssetClick} activeIndex={activeIndex} activeShape={renderActiveShape} onMouseEnter={(data, index) => { setActiveIndex(index); onHover(data); }} onMouseLeave={() => { setActiveIndex(null); onHover(null); }}>{outerData.map((e, i) => <Cell key={i} fill={e.fill} />)}</Pie>
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
};

// --- MODALS ---
const MitigationModal = ({ asset, onClose, onMitigate }) => {
  const [measure, setMeasure] = useState("");
  const threat = STATIC_THREATS[0];
  return (
    <motion.div initial={{opacity:0}} animate={{opacity:1}} exit={{opacity:0}} className="fixed inset-0 z-[9999] flex items-center justify-center bg-black/80 backdrop-blur-md p-4">
       <div className="w-full max-w-2xl glass-panel p-8 rounded-2xl flex flex-col gap-6">
          <div className="flex justify-between items-start border-b border-white/10 pb-4"><div><h2 className="text-2xl font-bold text-white uppercase flex items-center gap-2"><Shield className="text-omega-cyan"/> Tactical Response</h2><div className="text-sm text-white/50 font-mono mt-1">Asset ID: {asset.id}</div></div><button onClick={onClose}><X className="text-white/50 hover:text-white"/></button></div>
          <div className="grid grid-cols-2 gap-4"><div className="p-4 bg-red-900/20 border border-red-500/30 rounded-xl"><div className="text-xs text-red-400 uppercase font-bold mb-1">Detected Threat</div><div className="text-lg text-white font-bold">{threat.n}</div><div className="text-xs text-white/50 mt-1">{threat.cve}</div></div><div className="p-4 bg-white/5 border border-white/10 rounded-xl"><div className="text-xs text-white/40 uppercase font-bold mb-1">Asset Status</div><div className="text-lg text-red-500 font-bold uppercase">{asset.status}</div><div className="text-xs text-white/50 mt-1">{asset.ip}</div></div></div>
          <div className="space-y-4"><div className="text-sm font-bold text-white uppercase tracking-wider">Mitigation Protocol</div><textarea className="w-full bg-black/50 border border-white/20 rounded-xl p-4 text-white focus:border-omega-cyan outline-none font-mono text-sm" rows={3} placeholder="Describe mitigation actions taken..." value={measure} onChange={e=>setMeasure(e.target.value)}></textarea><button onClick={()=>{onMitigate(asset.id, threat.id, measure); onClose();}} className="w-full py-4 bg-omega-cyan hover:bg-white text-black font-bold uppercase tracking-widest rounded-xl transition-all shadow-laser flex items-center justify-center gap-2"><Zap size={18}/> Execute Containment</button></div>
       </div>
    </motion.div>
  );
};

// --- AI REPORT GENERATOR ---
const GeneratedReportView = ({ threat, onClose }) => {
    return (
        <motion.div initial={{opacity:0}} animate={{opacity:1}} exit={{opacity:0}} className="fixed inset-0 z-[99999] bg-[#e0e0e0] overflow-y-auto text-black font-serif p-8 flex justify-center">
            <div className="w-[210mm] min-h-[297mm] bg-white shadow-2xl p-12 relative">
                <button onClick={onClose} className="absolute top-4 right-4 print:hidden px-4 py-2 bg-black text-white rounded font-sans uppercase text-xs font-bold">Close / Print</button>
                <div className="border-b-4 border-black pb-4 mb-8 flex justify-between items-end">
                    <div>
                        <h1 className="text-4xl font-black uppercase tracking-tighter">Cyber Threat Intelligence</h1>
                        <div className="text-xl text-red-600 font-bold uppercase mt-2">Security Advisory</div>
                    </div>
                    <div className="text-right">
                        <div className="text-sm font-bold">DATE: {new Date().toLocaleDateString()}</div>
                        <div className="text-sm font-bold text-red-600">CLASSIFICATION: CRITICAL</div>
                    </div>
                </div>
                <div className="space-y-8">
                    <section>
                        <h2 className="text-2xl font-bold uppercase border-b border-black mb-4">Executive Summary</h2>
                        <p className="text-justify leading-relaxed mb-4">
                            A sophisticated campaign has been identified. Threat ID: <strong>{threat.id}</strong>.
                            Source Intelligence: <strong>{threat.source}</strong>.
                            This threat is classified as <strong>{threat.risk || "UNKNOWN"}</strong> and involves potential impact on operational technology. 
                        </p>
                    </section>
                    <section>
                        <h2 className="text-2xl font-bold uppercase border-b border-black mb-4">Threat Details</h2>
                        <table className="w-full border border-black text-left text-sm">
                            <tbody>
                                <tr className="border-b border-black"><th className="p-2 border-r border-black bg-gray-100 w-1/3">Name</th><td className="p-2">{threat.n || threat.name}</td></tr>
                                <tr className="border-b border-black"><th className="p-2 border-r border-black bg-gray-100">Description</th><td className="p-2">{threat.desc}</td></tr>
                                <tr className="border-b border-black"><th className="p-2 border-r border-black bg-gray-100">Date Detected</th><td className="p-2">{threat.last_seen || threat.date}</td></tr>
                                <tr className="border-b border-black"><th className="p-2 border-r border-black bg-gray-100">Classification</th><td className="p-2 font-bold text-red-600">{threat.risk || "N/A"}</td></tr>
                            </tbody>
                        </table>
                    </section>
                    <section>
                        <h2 className="text-2xl font-bold uppercase border-b border-black mb-4">Mitigation Strategies</h2>
                        <ul className="list-disc pl-5 space-y-2">
                            <li><strong>Immediate Patching:</strong> Apply relevant vendor patches within 24 hours.</li>
                            <li><strong>Network Segmentation:</strong> Isolate critical OT/ICS networks.</li>
                            <li><strong>Enhanced Monitoring:</strong> Deploy detection rules for the IOCs.</li>
                        </ul>
                    </section>
                    <footer className="mt-12 text-center text-xs text-gray-500 pt-4 border-t border-gray-300">Generated by RKH SENTINEL AI ENGINE | {new Date().getFullYear()} Â© RKH Intelligence.</footer>
                </div>
            </div>
        </motion.div>
    );
};

const ThreatDetailModal = ({ threat, onClose }) => {
    const [generating, setGenerating] = useState(false);
    const [showReport, setShowReport] = useState(false);
    const handleGenerate = () => {
        setGenerating(true);
        setTimeout(() => { setGenerating(false); setShowReport(true); }, 2000);
    };
    if (showReport) return <GeneratedReportView threat={threat} onClose={onClose} />;
    return (
        <motion.div initial={{opacity:0}} animate={{opacity:1}} exit={{opacity:0}} className="fixed inset-0 z-[9999] flex items-center justify-center bg-black/80 backdrop-blur-md p-4">
            <div className="w-full max-w-2xl glass-panel p-8 rounded-2xl flex flex-col gap-6 relative">
                 <button onClick={onClose} className="absolute top-6 right-6 text-white/50 hover:text-white"><X/></button>
                 <div className="flex items-center gap-3"><span className="px-2 py-1 bg-red-500/20 border border-red-500 text-red-500 text-xs font-bold rounded uppercase">{threat.risk || "INFO"}</span><span className="text-xs font-mono text-white/40">{threat.id}</span></div>
                 <h2 className="text-3xl font-black text-white tracking-tighter break-words">{threat.n || threat.name || threat.value}</h2>
                 <div className="space-y-6 text-sm">
                      <div className="grid grid-cols-2 gap-4"><div className="p-4 bg-white/5 rounded border border-white/10"><div className="text-xs text-white/40 uppercase mb-1">Confidence</div><div className="text-omega-green font-bold text-lg">{threat.confidence || "N/A"}</div></div><div className="p-4 bg-white/5 rounded border border-white/10"><div className="text-xs text-white/40 uppercase mb-1">Source</div><div className={clsx("font-bold text-lg text-white")}>{threat.source || "Internal"}</div></div></div>
                      <div><div className="text-xs text-white/40 uppercase mb-1 font-bold">Description</div><div className="text-white leading-relaxed text-lg opacity-80 max-h-32 overflow-y-auto">{threat.desc || "No description available."}</div></div>
                      <div className="grid grid-cols-2 gap-8 py-4 border-y border-white/10"><div><div className="text-xs text-white/40 uppercase mb-1">Author / Org</div><div className="flex items-center gap-2 text-white"><Users size={14}/> {threat.author || "Unknown"}</div></div><div><div className="text-xs text-white/40 uppercase mb-1">Date</div><div className="flex items-center gap-2 text-white"><Calendar size={14}/> {threat.last_seen || threat.date}</div></div></div>
                 </div>
                 <div className="flex gap-4">
                    <button onClick={onClose} className="flex-1 py-3 bg-white/10 hover:bg-white/20 text-white font-bold rounded-xl transition-all">Close</button>
                    <button onClick={handleGenerate} disabled={generating} className="flex-1 py-3 bg-omega-cyan hover:bg-white text-black font-bold rounded-xl transition-all flex items-center justify-center gap-2">
                        {generating ? <><Loader2 className="animate-spin"/> AI Analyzing...</> : <><FileText size={18}/> Generate AI Report</>}
                    </button>
                 </div>
            </div>
        </motion.div>
    )
}

// --- OVERVIEW DASHBOARD (REDESIGNED COMPACT VERSION) ---
const OverviewDashboard = ({ setView, onInvestigate, threats, malware, iocs }) => {
  const displayThreats = (threats && threats.length) ? threats : STATIC_THREATS;
  const displayMalware = (malware && malware.length) ? malware : STATIC_MALWARE;
  const displayIOCs = (iocs && iocs.length) ? iocs : STATIC_IOCS;

  const breachFreeDays = useMemo(() => {
    const iso = (import.meta as any).env?.VITE_LAST_BREACH_DATE || "2025-01-01";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return null;
    return Math.max(0, Math.floor((Date.now() - d.getTime()) / 86400000));
  }, []);

  // Compact Stats Cards
  const stats = [
    { label: "TOTAL ENTITIES", val: "256", delta: "+289", icon: Database, color: "text-omega-cyan", trend: "up" },
    { label: "RELATIONSHIPS", val: "3.2K", delta: "+1.2K", icon: Network, color: "text-omega-purple", trend: "up" },
    { label: "THREATS & IOCs", val: "29.7K", delta: "+12", icon: AlertTriangle, color: "text-omega-amber", trend: "up" },
    { label: "OBSERVABLES", val: "10.1M", delta: "+1.3K", icon: Eye, color: "text-omega-green", trend: "up" },
    { label: "ACTIVE ALERTS", val: "42", delta: "-8", icon: AlertOctagon, color: "text-omega-red", trend: "down" },
    { label: "MITIGATIONS", val: "89%", delta: "+3.2%", icon: Shield, color: "text-omega-gold", trend: "up" },
  ];

  // Mini Navigation Tiles
  const quickActions = [
    { label: "MAP", icon: Globe, onClick: () => setView("dashboard"), color: "bg-omega-cyan/20 border-omega-cyan" },
    { label: "ASSETS", icon: Grid, onClick: () => setView("assets"), color: "bg-omega-purple/20 border-omega-purple" },
    { label: "THREAT DB", icon: Database, onClick: () => setView("threats"), color: "bg-omega-amber/20 border-omega-amber" },
    { label: "AI HUNTER", icon: MessageSquare, onClick: () => setView("hunter"), color: "bg-omega-green/20 border-omega-green" },
    { label: "REPORTS", icon: FileText, onClick: () => setView("threats"), color: "bg-omega-blue/20 border-omega-blue" },
    { label: "SETTINGS", icon: Settings, onClick: () => {}, color: "bg-white/10 border-white/20" },
  ];

  // Top APTs Data
  const topApts = [
    { name: "Sandworm", country: "RU", status: "Active", risk: 92 },
    { name: "Dizzy Bear", country: "CN", status: "Active", risk: 74 },
    { name: "Volt Typhoon", country: "CN", status: "Active", risk: 88 },
    { name: "Lazarus", country: "KP", status: "Active", risk: 96 },
    { name: "OilRig", country: "IR", status: "Active", risk: 67 },
  ];

  // Critical Vulnerabilities
  const criticalVulns = [
    { cve: "CVE-2023-34362", name: "MOVEit SQLi", score: 9.8, exploit: true },
    { cve: "CVE-2024-44228", name: "Log4Shell Variant", score: 10.0, exploit: true },
    { cve: "CVE-2023-23397", name: "Outlook EoP", score: 9.8, exploit: false },
    { cve: "CVE-2023-4966", name: "Citrix Bleed", score: 9.4, exploit: true },
  ];

  // Live Activity Stream
  const activityStream = [
    { time: "14:23:45", event: "Anomalous DNS query detected", severity: "medium", system: "DMZ-Proxy-01" },
    { time: "14:21:12", event: "CVE-2023-34362 exploit attempt", severity: "critical", system: "Web-SRV-42" },
    { time: "14:19:33", event: "New IOC added to database", severity: "low", system: "Threat Intel" },
    { time: "14:17:55", event: "Successful mitigation applied", severity: "info", system: "SCADA-CTRL-08" },
  ];

  // Threat Radar Data
  const radarData = [
    { category: "SCADA", risk: 78, detection: 65 },
    { category: "CCTV", risk: 46, detection: 82 },
    { category: "ACS", risk: 33, detection: 45 },
    { category: "Network", risk: 67, detection: 90 },
    { category: "Endpoints", risk: 52, detection: 73 },
  ];

  // Performance Metrics
  const performanceData = [
    { time: "00:00", cpu: 42, memory: 67 },
    { time: "04:00", cpu: 38, memory: 65 },
    { time: "08:00", cpu: 78, memory: 82 },
    { time: "12:00", cpu: 65, memory: 74 },
    { time: "16:00", cpu: 88, memory: 91 },
    { time: "20:00", cpu: 54, memory: 69 },
  ];

  // Compact Stat Card Component
  const StatCard = ({ item }) => {
    const Icon = item.icon;
    return (
      <div className="glass-card rounded-xl p-3 hover:border-omega-cyan/40 transition-all duration-300 border border-white/10 bg-black/25">
        <div className="flex items-start justify-between mb-2">
          <div>
            <div className="text-[10px] uppercase font-bold tracking-[0.2em] text-white/40">{item.label}</div>
            <div className={clsx("text-xl font-black mt-1", item.color)}>{item.val}</div>
          </div>
          <div className="p-2 rounded-lg bg-white/5">
            <Icon size={16} className="text-white/60" />
          </div>
        </div>
        <div className="flex items-center justify-between">
          <span className={clsx(
            "text-[9px] font-bold px-1.5 py-0.5 rounded",
            item.trend === "up" ? "bg-green-500/20 text-green-400" : "bg-red-500/20 text-red-400"
          )}>
            {item.trend === "up" ? "â†‘" : "â†“"} {item.delta}
          </span>
          <div className="text-[9px] text-white/30 font-mono">24h</div>
        </div>
      </div>
    );
  };

  // Quick Action Button
  const QuickAction = ({ action }) => {
    const Icon = action.icon;
    return (
      <button
        onClick={action.onClick}
        className={clsx(
          "flex flex-col items-center justify-center p-3 rounded-xl border transition-all duration-300 hover:scale-105",
          action.color
        )}
      >
        <Icon size={18} className="text-white/80 mb-2" />
        <span className="text-[10px] font-bold tracking-widest text-white/70">{action.label}</span>
      </button>
    );
  };

  // Ticker Component
  const Ticker = () => (
    <div className="glass-card px-3 py-2 mb-4 overflow-hidden border border-white/10">
      <div className="flex items-center gap-2">
        <div className="flex items-center gap-2">
          <span className="w-1.5 h-1.5 rounded-full bg-omega-cyan animate-pulse" />
          <span className="text-[10px] font-bold tracking-[0.2em] uppercase text-white/60">LIVE FEED</span>
        </div>
        <div className="flex-1 overflow-hidden">
          <motion.div
            className="whitespace-nowrap text-[11px] font-mono text-white/50"
            animate={{ x: ["100%", "-100%"] }}
            transition={{ duration: 40, ease: "linear", repeat: Infinity }}
          >
            {["APT-29 active in network sector", "New critical CVE published", "AI Hunter detected anomaly", "System health: 98% optimal"].map((t, i) => (
              <span key={i} className="mx-6">
                â€¢ {t}
              </span>
            ))}
          </motion.div>
        </div>
      </div>
    </div>
  );

  // APT Risk Badge
  const AptRiskBadge = ({ apt }) => (
    <div className="flex items-center justify-between p-2 rounded-lg border border-white/10 hover:border-omega-red/30 transition-colors">
      <div className="flex items-center gap-3">
        <div className="w-8 h-8 rounded-full bg-red-500/20 flex items-center justify-center">
          <Skull size={14} className="text-red-400" />
        </div>
        <div>
          <div className="text-sm font-bold text-white">{apt.name}</div>
          <div className="text-[10px] text-white/40">{apt.country} â€¢ {apt.status}</div>
        </div>
      </div>
      <div className="text-right">
        <div className={clsx(
          "text-xs font-bold",
          apt.risk > 85 ? "text-red-400" : apt.risk > 70 ? "text-orange-400" : "text-yellow-400"
        )}>
          {apt.risk}%
        </div>
        <div className="w-16 h-1 bg-white/10 rounded-full overflow-hidden mt-1">
          <div 
            className={clsx(
              "h-full rounded-full",
              apt.risk > 85 ? "bg-red-500" : apt.risk > 70 ? "bg-orange-500" : "bg-yellow-500"
            )}
            style={{ width: `${apt.risk}%` }}
          />
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex flex-col h-full p-3 gap-3 overflow-auto bg-omega-bg">
      {/* Header */}
      <div className="flex items-center justify-between mb-2">
        <div>
          <h1 className="text-xl font-black text-white">Threat Intelligence Dashboard</h1>
          <div className="text-xs text-white/40">Real-time monitoring & analysis</div>
        </div>
        <div className="flex items-center gap-2">
          <div className="text-xs text-white/40 font-mono">
            {new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
          </div>
          <div className="w-2 h-2 rounded-full bg-omega-green animate-pulse" />
        </div>
      </div>

      {/* Ticker */}
      <Ticker />

      {/* Stats Grid */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-2">
        {stats.map((s, i) => <StatCard key={i} item={s} />)}
      </div>

      {/* Quick Actions */}
      <div className="grid grid-cols-3 md:grid-cols-6 gap-2">
        {quickActions.map((action, i) => (
          <QuickAction key={i} action={action} />
        ))}
      </div>

      {/* Main Content Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3 flex-1 min-h-0">
        {/* Left Column */}
        <div className="space-y-3">
          {/* APT Risk Panel */}
          <div className="glass-card rounded-xl p-3 border border-white/10">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <Target size={16} className="text-omega-red" />
                <span className="text-sm font-bold text-white">TOP APT GROUPS</span>
              </div>
              <span className="text-[10px] px-2 py-1 bg-red-500/20 text-red-300 rounded">ACTIVE</span>
            </div>
            <div className="space-y-2">
              {topApts.map((apt, i) => (
                <AptRiskBadge key={i} apt={apt} />
              ))}
            </div>
          </div>

          {/* System Health */}
          <div className="glass-card rounded-xl p-3 border border-white/10">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <Activity size={16} className="text-omega-green" />
                <span className="text-sm font-bold text-white">SYSTEM HEALTH</span>
              </div>
              <div className="text-[10px] text-white/40">Last 24h</div>
            </div>
            <div className="h-32">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={performanceData}>
                  <defs>
                    <linearGradient id="cpuGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#21e6ff" stopOpacity={0.8}/>
                      <stop offset="95%" stopColor="#21e6ff" stopOpacity={0}/>
                    </linearGradient>
                    <linearGradient id="memGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#00ffae" stopOpacity={0.8}/>
                      <stop offset="95%" stopColor="#00ffae" stopOpacity={0}/>
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" />
                  <XAxis dataKey="time" tick={{ fill: "rgba(255,255,255,0.4)", fontSize: 10 }} />
                  <YAxis tick={{ fill: "rgba(255,255,255,0.4)", fontSize: 10 }} />
                  <RechartsTooltip 
                    contentStyle={{ 
                      backgroundColor: 'rgba(13, 18, 32, 0.9)',
                      border: '1px solid rgba(33, 230, 255, 0.3)',
                      borderRadius: '8px'
                    }}
                  />
                  <Area type="monotone" dataKey="cpu" stroke="#21e6ff" fill="url(#cpuGrad)" strokeWidth={2} />
                  <Area type="monotone" dataKey="memory" stroke="#00ffae" fill="url(#memGrad)" strokeWidth={2} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>

        {/* Middle Column */}
        <div className="space-y-3">
          {/* Threat Radar */}
          <div className="glass-card rounded-xl p-3 border border-white/10 h-full">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <Radar size={16} className="text-omega-cyan" />
                <span className="text-sm font-bold text-white">THREAT RADAR</span>
              </div>
              <span className="text-[10px] px-2 py-1 bg-omega-cyan/20 text-omega-cyan rounded">LIVE</span>
            </div>
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <RadarChart data={radarData}>
                  <PolarGrid stroke="rgba(255,255,255,0.1)" />
                  <PolarAngleAxis dataKey="category" tick={{ fill: "rgba(255,255,255,0.6)", fontSize: 10 }} />
                  <PolarRadiusAxis tick={false} axisLine={false} />
                  <RechartsRadar name="Risk Level" dataKey="risk" stroke="#ff3b57" fill="#ff3b57" fillOpacity={0.2} strokeWidth={2} />
                  <RechartsRadar name="Detection" dataKey="detection" stroke="#21e6ff" fill="#21e6ff" fillOpacity={0.1} strokeWidth={2} />
                  <Legend wrapperStyle={{ fontSize: 10, color: "rgba(255,255,255,0.5)" }} />
                </RadarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>

        {/* Right Column */}
        <div className="space-y-3">
          {/* Critical Vulnerabilities */}
          <div className="glass-card rounded-xl p-3 border border-white/10">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <AlertTriangle size={16} className="text-omega-amber" />
                <span className="text-sm font-bold text-white">CRITICAL VULNERABILITIES</span>
              </div>
              <span className="text-[10px] px-2 py-1 bg-red-500/20 text-red-300 rounded">EXPLOITED</span>
            </div>
            <div className="space-y-2">
              {criticalVulns.map((vuln, i) => (
                <div key={i} className="flex items-center justify-between p-2 rounded-lg border border-white/10 hover:border-red-500/30 transition-colors">
                  <div>
                    <div className="text-xs font-bold text-white">{vuln.cve}</div>
                    <div className="text-[10px] text-white/60 truncate max-w-[120px]">{vuln.name}</div>
                  </div>
                  <div className="flex items-center gap-2">
                    <div className={clsx(
                      "text-xs font-bold",
                      vuln.score >= 9 ? "text-red-400" : "text-orange-400"
                    )}>
                      {vuln.score}
                    </div>
                    {vuln.exploit && (
                      <div className="w-2 h-2 rounded-full bg-red-500 animate-pulse" />
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Activity Stream */}
          <div className="glass-card rounded-xl p-3 border border-white/10">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <Activity size={16} className="text-omega-purple" />
                <span className="text-sm font-bold text-white">ACTIVITY STREAM</span>
              </div>
              <RefreshCw size={12} className="text-white/40 cursor-pointer hover:text-white" />
            </div>
            <div className="space-y-2 max-h-40 overflow-y-auto">
              {activityStream.map((event, i) => (
                <div key={i} className="flex items-start gap-2 p-2 rounded-lg hover:bg-white/5 transition-colors">
                  <div className="text-[10px] text-white/30 font-mono mt-0.5">{event.time}</div>
                  <div className="flex-1">
                    <div className="text-xs text-white">{event.event}</div>
                    <div className="text-[10px] text-white/40">{event.system}</div>
                  </div>
                  <span className={clsx(
                    "text-[10px] px-2 py-0.5 rounded",
                    event.severity === "critical" ? "bg-red-500/20 text-red-300" :
                    event.severity === "medium" ? "bg-yellow-500/20 text-yellow-300" :
                    "bg-green-500/20 text-green-300"
                  )}>
                    {event.severity}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {/* Breach Free Days */}
          <div className="glass-card rounded-xl p-3 border border-white/10">
            <div className="flex items-center justify-between">
              <div>
                <div className="text-[10px] uppercase font-bold tracking-widest text-white/40">BREACH FREE</div>
                <div className="text-2xl font-black text-omega-green drop-shadow-[0_0_10px_rgba(0,255,174,0.3)]">
                  {breachFreeDays ?? "â€”"}
                </div>
                <div className="text-[10px] text-white/30 mt-1">days since last incident</div>
              </div>
              <div className="p-3 rounded-lg bg-omega-green/10 border border-omega-green/30">
                <Shield size={20} className="text-omega-green" />
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Footer Status */}
      <div className="flex items-center justify-between text-[10px] text-white/30 pt-2 border-t border-white/10">
        <div className="flex items-center gap-4">
          <span className="flex items-center gap-1">
            <span className="w-1.5 h-1.5 rounded-full bg-omega-green" />
            Systems: 98%
          </span>
          <span className="flex items-center gap-1">
            <span className="w-1.5 h-1.5 rounded-full bg-omega-cyan" />
            Network: 100%
          </span>
          <span className="flex items-center gap-1">
            <span className="w-1.5 h-1.5 rounded-full bg-omega-amber" />
            Threats: 42
          </span>
        </div>
        <div className="font-mono">
          RKH Sentinel v4.8.2 â€¢ Last updated: {new Date().toLocaleTimeString()}
        </div>
      </div>
    </div>
  );
};
// End of OverviewDashboard

// --- STATION MODAL ---
const StationModal = ({ station, onClose, mitigations, onMitigate }) => {
  const [selectedAsset, setSelectedAsset] = useState(null);
  const [hoveredItem, setHoveredItem] = useState(null);
  const [measure, setMeasure] = useState("");
  if (!station) return null;
  return (
    <motion.div initial={{opacity:0}} animate={{opacity:1}} exit={{opacity:0}} className="fixed inset-0 z-[9999] flex items-center justify-center bg-black/50 backdrop-blur-sm p-4">
       <div className="w-full max-w-7xl h-[90vh] glass-panel p-0 flex flex-col rounded-3xl overflow-hidden relative shadow-2xl bg-transparent">
             <div className="flex justify-between items-center p-8 border-b border-white/10 z-10"><div><h3 className="text-5xl font-black text-white tracking-tighter uppercase text-glow">{station.name}</h3><div className="flex gap-6 mt-3 text-sm font-mono text-white text-glow"><span className="flex items-center gap-2"><Server size={14}/> {station.assets.length} ASSETS</span><span className={clsx("flex items-center gap-2", station.assets.some(a=>a.status==="WARNING") ? "text-red-400" : "text-omega-cyan")}>{station.assets.some(a=>a.status==="WARNING") ? <><AlertTriangle size={14}/> THREAT DETECTED</> : <><CheckCircle size={14}/> SECURE</>}</span></div></div><button onClick={onClose} className="p-4 hover:bg-white/10 rounded-full transition-all text-white hover:text-omega-cyan"><X size={32}/></button></div>
             <div className="flex-1 flex overflow-hidden relative">
                <motion.div layout className="h-full flex items-center justify-center relative p-8" initial={{ width: "100%" }} animate={{ width: selectedAsset ? "50%" : "100%" }} transition={{ duration: 0.5, ease: "easeInOut" }}>
                   <div className="absolute inset-0 flex items-center justify-center pointer-events-none z-0"><div className="flex flex-col items-center justify-center transition-all duration-300 transform scale-150"><div className="drop-shadow-[0_0_15px_rgba(255,255,255,0.5)]">{hoveredItem ? getIconForSystem(hoveredItem.sys || hoveredItem.name) : <Globe size={64} className="text-white/50"/>}</div><div className="text-sm text-white font-bold mt-4 font-mono uppercase tracking-widest text-glow">{hoveredItem ? (hoveredItem.sys || hoveredItem.name) : "SELECT SYSTEM"}</div></div></div>
                   <DaisyDisk assets={station.assets} stationName={station.name} mitigations={mitigations} onAssetClick={(data) => setSelectedAsset(data.payload)} onHover={setHoveredItem} isExpanded={!selectedAsset} />
                </motion.div>
                <AnimatePresence>{selectedAsset && (
                  <motion.div initial={{ x: "100%", opacity: 0 }} animate={{ x: 0, opacity: 1 }} exit={{ x: "100%", opacity: 0 }} transition={{ duration: 0.5, ease: "easeInOut" }} className="w-1/2 h-full border-l border-white/10 bg-transparent p-10 overflow-y-auto absolute right-0 top-0 bottom-0 z-20 backdrop-blur-2xl">
                     <div className="space-y-8">
                        <div className="flex justify-between items-start border-b border-white/10 pb-6"><div><div className="text-xs text-white/60 font-mono mb-2 uppercase tracking-wider text-glow">Asset Identification</div><div className="text-4xl font-bold text-white mb-3 text-glow">{selectedAsset.n}</div><div className="flex gap-3"><span className="px-4 py-1.5 bg-white/20 rounded-full text-xs font-bold text-omega-cyan shadow-sm">{selectedAsset.type}</span><span className="px-4 py-1.5 bg-white/20 rounded-full text-xs font-bold text-white shadow-sm">{selectedAsset.sys}</span></div></div><button onClick={() => setSelectedAsset(null)} className="text-white/50 hover:text-white transition-colors"><X size={24}/></button></div>
                        <div className={clsx("p-6 rounded-2xl border transition-all shadow-lg", selectedAsset.status === "WARNING" && !mitigations[selectedAsset.id] ? "bg-red-500/20 border-red-500/50" : "bg-green-500/20 border-green-500/50")}>
                           <div className={clsx("font-bold text-lg mb-2 flex items-center gap-3 text-glow", selectedAsset.status==="WARNING" && !mitigations[selectedAsset.id] ?"text-white":"text-white")}>{selectedAsset.status === "WARNING" && !mitigations[selectedAsset.id] ? <><AlertTriangle size={24} className="text-red-400"/> THREAT DETECTED</> : <><CheckCircle size={24} className="text-green-400"/> SYSTEM SECURE</>}</div>
                           {selectedAsset.status === "WARNING" && !mitigations[selectedAsset.id] && <div className="text-white text-base pl-9 text-glow">Vulnerability: CVE-2023-34362 (SQL Injection).</div>}
                        </div>
                        {mitigations[selectedAsset.id] ? (<div className="p-6 bg-omega-amber/20 border border-omega-amber/50 rounded-2xl text-center shadow-lg"><div className="font-bold flex items-center justify-center gap-3 text-omega-amber text-xl text-glow"><CheckCircle size={28}/> MITIGATION APPLIED</div><div className="text-base text-white mt-3 italic text-glow">"{mitigations[selectedAsset.id].measure}"</div></div>) : (selectedAsset.status === "WARNING" && (<div className="space-y-4"><div className="text-sm text-white font-bold uppercase tracking-widest text-glow">Deploy Countermeasures</div><input type="text" placeholder="Enter mitigation protocol..." className="w-full bg-white/10 border border-white/30 rounded-xl p-5 text-base text-white focus:border-omega-cyan outline-none transition-all placeholder-white/50 shadow-inner" value={measure} onChange={e=>setMeasure(e.target.value)} /><button onClick={() => { onMitigate(selectedAsset.id, "T001", measure); setMeasure(""); }} className="w-full bg-omega-cyan hover:bg-white text-black font-bold py-5 rounded-xl transition-all shadow-glow uppercase tracking-widest text-sm flex items-center justify-center gap-2">Execute Protocol <ChevronRight size={16}/></button></div>))}
                     </div>
                  </motion.div>
                )}</AnimatePresence>
             </div>
       </div>
    </motion.div>
  );
};

// --- ASSET INVENTORY ---
const AssetInventory = ({ mitigations, onMitigate, globalFilter }) => {
  const [flipped, setFlipped] = useState({});
  const [groupBy, setGroupBy] = useState("Station");
  const [activeTab, setActiveTab] = useState("grid");
  const [investigatingAsset, setInvestigatingAsset] = useState(null);

  const filteredAssets = useMemo(() => {
     if (!globalFilter) return ASSETS;
     const lower = globalFilter.toLowerCase();
     return ASSETS.filter(a => a.n.toLowerCase().includes(lower) || a.loc.toLowerCase().includes(lower) || a.ip.includes(lower));
  }, [globalFilter]);

  const groupedAssets = useMemo(() => {
     const groups = {};
     filteredAssets.forEach(a => {
        let key = a.loc;
        if (groupBy === "Type") key = a.sys;
        if (groupBy === "Threat") key = a.status === "WARNING" ? "Critical Risks" : "Secured Assets";
        if (!groups[key]) groups[key] = [];
        groups[key].push(a);
     });
     return Object.entries(groups).sort();
  }, [groupBy, filteredAssets]);

  const stats = useMemo(() => {
     const total = filteredAssets.length;
     const critical = filteredAssets.filter(a => a.status === "WARNING").length;
     const mitigated = filteredAssets.filter(a => mitigations[a.id]).length;
     return { total, critical, mitigated };
  }, [mitigations, filteredAssets]);

  return (
    <div className="flex flex-col h-full">
       <div className="p-6 pb-2 grid grid-cols-4 gap-4">
          <div className="glass-panel p-4 flex items-center gap-4 bg-white/5"><div className="p-3 bg-white/10 rounded-full"><Server size={24}/></div><div><div className="text-2xl font-bold text-white">{stats.total}</div><div className="text-xs text-white/50 uppercase">Total Assets</div></div></div>
          <div className="glass-panel p-4 flex items-center gap-4 bg-red-500/10 border border-red-500/30"><div className="p-3 bg-red-500/20 rounded-full text-red-500"><AlertTriangle size={24}/></div><div><div className="text-2xl font-bold text-red-500">{stats.critical}</div><div className="text-xs text-red-300 uppercase">Critical Risks</div></div></div>
          <div className="glass-panel p-4 flex items-center gap-4 bg-omega-green/10 border border-omega-green/30"><div className="p-3 bg-omega-green/20 rounded-full text-omega-green"><CheckCircle size={24}/></div><div><div className="text-2xl font-bold text-omega-green">{stats.mitigated}</div><div className="text-xs text-green-300 uppercase">Mitigated</div></div></div>
          <div className="glass-panel p-2 flex gap-2 items-center justify-center">
             <button onClick={() => setActiveTab("grid")} className={clsx("flex-1 h-full rounded flex flex-col items-center justify-center transition-colors", activeTab==="grid"?"bg-omega-cyan text-black":"hover:bg-white/10 text-white/50")}><Grid size={18} /><span className="text-[10px] font-bold uppercase mt-1">Grid</span></button>
             <button onClick={() => setActiveTab("threats")} className={clsx("flex-1 h-full rounded flex flex-col items-center justify-center transition-colors", activeTab==="threats"?"bg-omega-cyan text-black":"hover:bg-white/10 text-white/50")}><Table size={18} /><span className="text-[10px] font-bold uppercase mt-1">Manage Threats</span></button>
          </div>
       </div>
       <div className="flex-1 overflow-hidden relative">
         {activeTab === "grid" ? (
             <div className="absolute inset-0 overflow-y-auto p-6 space-y-8">
                <div className="flex justify-end mb-4"><div className="flex gap-2">{["Station", "Type", "Threat"].map(g => (<button key={g} onClick={() => setGroupBy(g)} className={clsx("px-3 py-1 rounded text-xs border transition-all", groupBy === g ? "bg-omega-cyan text-black border-omega-cyan font-bold" : "border-white/20 text-white/60 hover:text-white")}>{g}</button>))}</div></div>
                {groupedAssets.map(([groupName, items]) => (
                    <div key={groupName} className="space-y-4">
                        <div className="flex items-center gap-3 border-b border-white/10 pb-2 sticky top-0 bg-black/80 backdrop-blur-md z-10 py-2">{groupBy === "Station" ? <MapPin size={18} className="text-omega-cyan"/> : (groupBy === "Type" ? <Box size={18} className="text-omega-gold"/> : <Shield size={18} className="text-red-500"/>)}<span className="text-xl font-bold text-white uppercase tracking-wider">{groupName}</span><span className="text-xs font-bold text-black bg-white px-2 py-0.5 rounded-full">{items.length}</span></div>
                        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">{items.map(asset => (<AssetCard key={asset.id} asset={asset} isFlipped={flipped[asset.id]} onClick={() => setFlipped(p => ({...p, [asset.id]: !p[asset.id]}))} />))}</div>
                    </div>
                ))}
             </div>
         ) : (
            <div className="absolute inset-0 overflow-y-auto p-6">
                <div className="glass-panel overflow-hidden rounded-xl">
                    <table className="w-full text-left text-sm text-white">
                        <thead className="bg-white/10 text-xs uppercase font-mono text-white/60"><tr><th className="p-4">Asset Name</th><th className="p-4">Location</th><th className="p-4">Status</th><th className="p-4">Associated Threat / CVE</th><th className="p-4">IOC / Hash</th><th className="p-4 text-right">Action</th></tr></thead>
                        <tbody className="divide-y divide-white/10">
                            {filteredAssets.filter(a => a.status === "WARNING").map(asset => {
                                const threat = STATIC_THREATS[0];
                                return (
                                <tr key={asset.id} className="hover:bg-white/5 transition-colors">
                                    <td className="p-4 font-bold">{asset.n}<div className="text-xs text-white/40 font-mono">{asset.ip}</div></td>
                                    <td className="p-4">{asset.loc}</td>
                                    <td className="p-4">{mitigations[asset.id] ? <span className="px-2 py-1 bg-orange-500/20 text-orange-400 rounded text-xs font-bold border border-orange-500/30">MITIGATED</span> : <span className="px-2 py-1 bg-red-500/20 text-red-400 rounded text-xs font-bold border border-red-500/30">INFECTED</span>}</td>
                                    <td className="p-4"><div className="font-bold text-omega-magenta">{threat.n}</div><div className="text-xs font-mono text-white/50">{threat.cve}</div></td>
                                    <td className="p-4 font-mono text-xs text-white/70"><div>Hash: {STATIC_MALWARE[0].hash.substring(0,8)}...</div><div>IOCs: {threat.indicators}</div></td>
                                    <td className="p-4 text-right">
                                       {!mitigations[asset.id] && <button onClick={() => setInvestigatingAsset(asset)} className="px-3 py-1 bg-omega-cyan text-black font-bold rounded hover:bg-white transition-colors text-xs">INVESTIGATE</button>}
                                    </td>
                                </tr>
                            )})}
                             {filteredAssets.filter(a => a.status !== "WARNING").slice(0, 10).map(asset => (<tr key={asset.id} className="hover:bg-white/5 transition-colors opacity-50"><td className="p-4 font-bold">{asset.n}</td><td className="p-4">{asset.loc}</td><td className="p-4"><span className="px-2 py-1 bg-green-500/20 text-green-400 rounded text-xs font-bold">SECURE</span></td><td className="p-4 text-white/30">No active threats detected</td><td className="p-4 text-white/30">-</td><td className="p-4 text-right"><button className="text-white/30 hover:text-white"><Search size={16}/></button></td></tr>))}
                        </tbody>
                    </table>
                </div>
            </div>
         )}
       </div>
       <AnimatePresence>{investigatingAsset && <MitigationModal asset={investigatingAsset} onClose={() => setInvestigatingAsset(null)} onMitigate={onMitigate} />}</AnimatePresence>
    </div>
  );
};

// --- MAP VIEW ---
const MapView = ({ mitigations, onSelectStation }) => {
  const getStationStatus = (name) => {
      const stationAssets = ASSETS.filter(a => a.loc === name);
      if (stationAssets.length === 0) return "UNKNOWN";
      let hasRed = false; let hasAmber = false;
      stationAssets.forEach(a => { if (a.status === "WARNING") { if (mitigations[a.id]) { hasAmber = true; } else { hasRed = true; } } });
      if (hasRed) return "CRITICAL"; if (hasAmber) return "MITIGATED"; return "SECURE";
  };
  const createIcon = (status, line) => {
      let html = ""; const baseClass = "w-3 h-3 rounded-full border-2 border-white shadow-[0_0_10px_currentColor] bg-current"; 
      let lineColor = "#ff0055"; // Default Red
      if (line === "Gold") lineColor = "#d6a84a";
      if (line === "Green") lineColor = "#00ff9d";
      if (line === "TramOrange") lineColor = "#ff6600";
      if (line === "TramPink") lineColor = "#ff2edc";
      
      if (status === "CRITICAL") html = `<div class="relative flex items-center justify-center"><div class="${baseClass} animate-pulse" style="color: #ff0055; background-color: #ff0055; width: 16px; height: 16px;"></div><div class="absolute -top-6 alert-icon text-[#ff0055] drop-shadow-[0_0_5px_#000]"><svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="#ff0055" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg></div></div>`;
      else if (status === "MITIGATED") html = `<div class="relative flex items-center justify-center"><div class="${baseClass}" style="color: #ff6600; background-color: #ff6600;"></div><div class="absolute -top-6 text-[#ff6600] drop-shadow-[0_0_5px_#000]"><svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="#ff6600" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10"/></svg></div></div>`;
      else html = `<div class="${baseClass}" style="color: ${lineColor}; background-color: ${lineColor};"></div>`;
      return L.divIcon({ className: 'bg-transparent flex items-center justify-center', html, iconSize: [20, 20] });
  };
  return (
    <div className="w-full h-full relative z-0">
      <MapContainer center={[25.3900,51.5200]} zoom={12} zoomControl={false} className="w-full h-full grayscale opacity-80 mix-blend-plus-lighter">
        <TileLayer attribution="Esri" url="https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}"/>
        <Polyline positions={LINES_COORDINATES.Red} color="#ff0055" weight={3} opacity={0.4} />
        <Polyline positions={LINES_COORDINATES.RedBranch} color="#ff0055" weight={3} opacity={0.4} />
        <Polyline positions={LINES_COORDINATES.Gold} color="#d6a84a" weight={3} opacity={0.4} />
        <Polyline positions={LINES_COORDINATES.Green} color="#00ff9d" weight={3} opacity={0.4} />
        <Polyline positions={LINES_COORDINATES.TramOrange} color="#ff6600" weight={4} opacity={0.8} />
        <Polyline positions={LINES_COORDINATES.TramPink} color="#ff2edc" weight={4} opacity={0.8} dashArray="5,5" />
        {Object.entries(STATIONS_GEO).map(([name, coords]) => {
           const stationAssets = ASSETS.filter(a => a.loc === name);
           let line = "Red"; 
           if (LINES_COORDINATES.Gold.includes(coords)) line = "Gold"; 
           if (LINES_COORDINATES.Green.includes(coords)) line = "Green";
           if (LINES_COORDINATES.TramOrange.includes(coords)) line = "TramOrange";
           if (LINES_COORDINATES.TramPink.includes(coords)) line = "TramPink";
           const status = getStationStatus(name);
           return <Marker key={name} position={coords} icon={createIcon(status, line)} eventHandlers={{click: () => onSelectStation({name, assets: stationAssets})}} />;
        })}
      </MapContainer>
    </div>
  );
};

// --- AI HUNTER (TEMPLATE REDESIGN) ---
const HunterInterface = () => {
  const [connected, setConnected] = useState(false);
  const [statusLine, setStatusLine] = useState("Neural AI Bridge initializingâ€¦");
  const [systemLine, setSystemLine] = useState("RKH LIQUID GLASS SENTINEL v48.2 Online");
  const [prompt, setPrompt] = useState("");
  const [analyzing, setAnalyzing] = useState(false);
  const [lastResult, setLastResult] = useState("");

  useEffect(() => {
    const checkConnection = async () => {
      try {
        const res = await fetch("http://localhost:11434/api/tags");
        if (res.ok) {
          setConnected(true);
          setStatusLine("Neural AI Bridge initialized. Ready for threat analysis.");
        } else throw new Error("API unreachable");
      } catch (e) {
        setConnected(false);
        setStatusLine("Local AI unreachable. Running in simulation mode.");
      }
    };
    checkConnection();
  }, []);

  const simulate = (q) => {
    const canned = [
      "No direct correlation found. Suggest pivoting on DNS telemetry and process lineage.",
      "Medium-confidence match: activity resembles credential-dumping TTPs. Recommend hunting for LSASS access attempts.",
      "Potential lateral movement indicators detected. Validate SMB session anomalies and abnormal service creation.",
      "IOC enrichment complete. No known malware family match; treat as suspicious and isolate affected host for triage."
    ];
    return `AI Hunter Result:
- Query: ${q}
- Assessment: ${canned[Math.floor(Math.random() * canned.length)]}`;
  };

  const handleAnalyze = async () => {
    const q = prompt.trim();
    if (!q || analyzing) return;
    setAnalyzing(true);
    setLastResult("");

    try {
      if (connected) {
        const response = await fetch("http://localhost:11434/api/generate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ model: "mistral", prompt: q, stream: false }),
        });
        const data = await response.json();
        setLastResult((data && data.response) ? data.response : simulate(q));
      } else {
        await new Promise((r) => setTimeout(r, 650));
        setLastResult(simulate(q));
      }
    } catch (e) {
      setLastResult(simulate(q));
    } finally {
      setAnalyzing(false);
    }
  };

  const RiskRow = ({ label, pct, riskTone, barTone, risk }) => (
    <div className="space-y-2">
      <div className="flex items-center justify-between text-[11px]">
        <span className="text-white/55">{label}</span>
        <span className={clsx("font-bold", riskTone)}>{risk}</span>
      </div>
      <div className="h-2 bg-white/10 rounded-full overflow-hidden">
        <div className={clsx("h-full rounded-full", barTone)} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );

  return (
    <div className="h-full p-8 overflow-y-auto">
      <div className="mb-6">
        <div className="text-4xl font-black tracking-tight text-white">AI HUNTER</div>
        <div className="mt-2 text-white/45 text-sm">
          Advanced neural network for threat analysis and prediction
        </div>
      </div>

      <div className="grid grid-cols-12 gap-8">
        {/* LEFT: Neural Analysis */}
        <div className="col-span-8 glass-card rounded-2xl p-0 overflow-hidden border border-white/10 bg-black/30">
          <div className="p-5 border-b border-white/10 flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-xl bg-white/5 border border-white/10">
                <Cpu size={18} className="text-omega-cyan" />
              </div>
              <div className="text-sm font-bold tracking-widest text-white/80">NEURAL ANALYSIS</div>
            </div>

            <div className={clsx(
              "text-[10px] font-bold px-3 py-1 rounded-full border",
              connected ? "border-green-500/30 bg-green-500/10 text-green-300" : "border-yellow-500/30 bg-yellow-500/10 text-yellow-300"
            )}>
              {connected ? "CONNECTED" : "SIMULATION"}
            </div>
          </div>

          <div className="p-8">
            <div className="grid gap-6">
              <div className="rounded-2xl border border-white/10 bg-white/5 p-6 text-center">
                <div className="text-[11px] uppercase tracking-[0.22em] text-white/35 font-bold">SYSTEM</div>
                <div className="mt-2 text-omega-cyan font-mono">{systemLine}</div>
              </div>

              <div className="rounded-2xl border border-white/10 bg-white/5 p-6 text-center">
                <div className="text-[11px] uppercase tracking-[0.22em] text-white/35 font-bold">SYSTEM</div>
                <div className="mt-2 text-omega-cyan font-mono">{statusLine}</div>
              </div>

              {/* Result console (subtle, template-friendly) */}
              <div className={clsx(
                "rounded-2xl border border-white/10 bg-black/25 p-5 font-mono text-[12px] text-white/60 min-h-[110px] whitespace-pre-wrap",
                !lastResult && "opacity-70"
              )}>
                {lastResult || "Awaiting analysis requestâ€¦"}
              </div>
            </div>
          </div>

          <div className="p-5 border-t border-white/10 bg-black/20">
            <div className="flex gap-4">
              <input
                value={prompt}
                onChange={(e) => setPrompt(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && handleAnalyze()}
                placeholder="Ask about threats, analyze patterns, request predictions..."
                className="flex-1 px-5 py-4 rounded-2xl bg-white/5 border border-white/10 text-white placeholder-white/30 focus:border-omega-cyan outline-none transition-colors"
              />
              <button
                onClick={handleAnalyze}
                disabled={analyzing}
                className={clsx(
                  "px-8 py-4 rounded-2xl font-bold flex items-center gap-2 transition-colors",
                  analyzing ? "bg-white/10 text-white/40" : "bg-omega-cyan text-black hover:bg-white"
                )}
              >
                {analyzing ? <Loader2 className="animate-spin" size={18} /> : <Zap size={18} />}
                Analyze
              </button>
            </div>
          </div>
        </div>

        {/* RIGHT: Prediction + Active analysis */}
        <div className="col-span-4 flex flex-col gap-8">
          <div className="glass-card rounded-2xl p-0 overflow-hidden border border-white/10 bg-black/30 h-full flex flex-col">
            <div className="p-5 border-b border-white/10">
              <div className="text-sm font-bold tracking-widest text-white/80">THREAT PREDICTION</div>
            </div>
            <div className="p-5 space-y-5">
              <RiskRow label="SCADA Systems" pct={78} riskTone="text-red-300" barTone="bg-red-500" risk="High Risk" />
              <RiskRow label="CCTV Networks" pct={46} riskTone="text-yellow-300" barTone="bg-yellow-500" risk="Medium Risk" />
              <RiskRow label="Comm Systems" pct={22} riskTone="text-green-300" barTone="bg-green-500" risk="Low Risk" />
            </div>
          </div>

          <div className="glass-card rounded-2xl p-0 overflow-hidden border border-white/10 bg-black/30 h-full flex flex-col">
            <div className="p-5 border-b border-white/10">
              <div className="text-sm font-bold tracking-widest text-white/80">ACTIVE ANALYSIS</div>
            </div>
            <div className="p-5 space-y-3">
              <div className="flex items-center justify-between px-4 py-4 rounded-2xl bg-white/5 border border-white/10">
                <div className="text-sm text-white/70">Pattern Recognition</div>
                <Loader2 className="animate-spin text-omega-cyan" size={18} />
              </div>
              <div className="flex items-center justify-between px-4 py-4 rounded-2xl bg-white/5 border border-white/10">
                <div className="text-sm text-white/70">Threat Correlation</div>
                <span className="w-2.5 h-2.5 rounded-full bg-omega-green shadow-[0_0_10px_rgba(0,255,174,0.55)]" />
              </div>
              <div className="flex items-center justify-between px-4 py-4 rounded-2xl bg-white/5 border border-white/10">
                <div className="text-sm text-white/70">Anomaly Detection</div>
                <span className="w-2.5 h-2.5 rounded-full bg-omega-green shadow-[0_0_10px_rgba(0,255,174,0.55)]" />
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

// --- UPDATED THREAT DB (MERGED: LIVE + STATIC) ---
const ThreatDB = ({ threats, iocs, malware }) => {
  const [selectedItem, setSelectedItem] = useState(null);
  const [activeTab, setActiveTab] = useState("threats"); 

  // Merge Live data with Static Fallbacks if live data is empty
  const displayThreats = threats.length > 0 ? threats : STATIC_THREATS;
  const displayIOCs = iocs.length > 0 ? iocs : STATIC_IOCS;
  const displayMalware = malware.length > 0 ? malware : STATIC_MALWARE;

  return (
    <div className="h-full p-8 overflow-y-auto flex flex-col">
       <div className="flex gap-4 mb-8 border-b border-white/10 pb-4">
           <button onClick={() => setActiveTab("threats")} className={clsx("px-6 py-2 rounded text-sm font-bold uppercase transition-all", activeTab==="threats"?"bg-omega-cyan text-black":"text-white/40 hover:text-white bg-white/5")}>Threat Feeds (OTX/CISA)</button>
           <button onClick={() => setActiveTab("ioc")} className={clsx("px-6 py-2 rounded text-sm font-bold uppercase transition-all", activeTab==="ioc"?"bg-omega-orange text-black":"text-white/40 hover:text-white bg-white/5")}>Indicators (IOCs)</button>
           <button onClick={() => setActiveTab("malware")} className={clsx("px-6 py-2 rounded text-sm font-bold uppercase transition-all", activeTab==="malware"?"bg-omega-purple text-black":"text-white/40 hover:text-white bg-white/5")}>Malware (VirusTotal)</button>
       </div>

       <div className="flex flex-1 overflow-hidden">
          <div className={clsx("transition-all duration-500 overflow-y-auto pr-4", selectedItem ? "w-1/2" : "w-full")}>
             
             {activeTab === "threats" && (
                <div className="grid gap-4">
                    {displayThreats.map((t,i) => (
                       <div key={i} onClick={() => setSelectedItem({type: 'threat', ...t})} className="glass-panel p-6 flex justify-between items-center border-l-4 border-l-red-500 cursor-pointer hover:bg-white/10 transition-all">
                          <div>
                            <div className="text-xl font-bold text-white flex items-center gap-3">{t.n} <span className="text-[10px] px-2 py-0.5 border border-white/20 rounded text-white/50">{t.source}</span></div>
                            <div className="text-sm text-white/60">{t.desc ? t.desc.substring(0, 100) : "No description"}...</div>
                          </div>
                          <div className="text-right"><div className="text-red-500 font-bold">{t.risk}</div><div className="text-xs text-white/40">{t.id}</div></div>
                       </div>
                    ))}
                </div>
             )}

             {activeTab === "ioc" && (
                <div className="grid gap-4">
                    <div className="text-xs font-mono text-white/50 mb-2 uppercase flex justify-between px-2"><span>Indicator Value</span><span>Confidence</span></div>
                    {displayIOCs.map((ioc,i) => (
                       <div key={i} onClick={() => setSelectedItem({type: 'ioc', ...ioc})} className="glass-panel p-4 flex justify-between items-center border-l-4 border-l-omega-orange cursor-pointer hover:bg-white/10 transition-all group">
                          <div>
                             <div className="flex items-center gap-3">
                                <span className="bg-white/10 text-[10px] font-bold px-2 py-0.5 rounded text-white/70">{ioc.type}</span>
                                <div className="font-mono text-white group-hover:text-omega-orange transition-colors truncate max-w-[300px]">{ioc.value}</div>
                             </div>
                             <div className="text-xs text-white/40 mt-1 flex gap-2"><span>Tag: {ioc.tag}</span><span>|</span><span>Source: {ioc.source}</span></div>
                          </div>
                          <div className="text-right">
                             <div className={clsx("font-bold text-sm", ioc.confidence==="Critical"?"text-red-500":"text-orange-400")}>{ioc.confidence}</div>
                             <div className="text-[10px] text-white/30">{ioc.seen}</div>
                          </div>
                       </div>
                    ))}
                </div>
             )}

             {activeTab === "malware" && (
                <div className="grid gap-4">
                    {displayMalware.map((m,i) => (
                       <div key={i} onClick={() => setSelectedItem({type: 'malware', ...m})} className="glass-panel p-6 border-l-4 border-l-purple-500 flex justify-between cursor-pointer hover:bg-white/10 transition-all">
                          <div>
                             <div className="font-bold text-white">{m.name}</div>
                             <div className="text-xs text-white/50">{m.hash}</div>
                          </div>
                          <div className="text-purple-400 font-mono text-right">
                             <div>{m.type}</div>
                             <div className="text-[10px] text-white/30">{m.source}</div>
                           </div>
                       </div>
                    ))}
                </div>
             )}
          </div>

          <AnimatePresence>
          {selectedItem && (
             selectedItem.type === 'threat' ? <ThreatDetailModal threat={selectedItem} onClose={() => setSelectedItem(null)} /> :
             <motion.div initial={{x: 100, opacity: 0}} animate={{x: 0, opacity: 1}} exit={{x: 100, opacity: 0}} className="w-1/2 pl-8 border-l border-white/10 ml-8">
                <div className="glass-panel p-8 h-full bg-black/40 relative overflow-y-auto">
                    <button onClick={() => setSelectedItem(null)} className="absolute top-6 right-6 text-white/50 hover:text-white"><X/></button>
                    
                    {/* MALWARE DETAIL VIEW */}
                    {selectedItem.type === 'malware' && (
                        <>
                        <h2 className="text-3xl font-bold text-purple-400 mb-2">{selectedItem.name}</h2>
                        <div className="text-xs font-mono text-white/50 mb-6">{selectedItem.hash}</div>
                        <div className="space-y-6 text-sm">
                           <div className="grid grid-cols-2 gap-4"><div className="p-4 bg-white/5 rounded border border-white/10"><div className="text-xs text-white/40 uppercase mb-1">Type</div><div className="text-white font-bold">{selectedItem.type}</div></div><div className="p-4 bg-white/5 rounded border border-white/10"><div className="text-xs text-white/40 uppercase mb-1">Family</div><div className="text-white font-bold">{selectedItem.family}</div></div></div>
                           <div className="grid grid-cols-2 gap-4"><div className="p-4 bg-white/5 rounded border border-white/10"><div className="text-xs text-white/40 uppercase mb-1">Confidence</div><div className="text-white font-bold">{selectedItem.confidence}</div></div><div className="p-4 bg-white/5 rounded border border-white/10"><div className="text-xs text-white/40 uppercase mb-1">Author</div><div className="text-white font-bold">{selectedItem.author}</div></div></div>
                           <div><div className="text-xs text-white/40 uppercase mb-1">Status</div><div className={clsx("font-bold", selectedItem.status==="Active"?"text-red-500":"text-green-500")}>{selectedItem.status.toUpperCase()}</div></div>
                           <div className="p-4 bg-red-900/20 border border-red-500/30 rounded text-red-300 font-mono text-xs">PATH: {selectedItem.path}<br/>DETECTED: {selectedItem.detected}</div>
                        </div>
                        </>
                    )}

                    {/* IOC DETAIL VIEW */}
                    {selectedItem.type === 'ioc' && (
                        <>
                        <div className="flex items-center gap-2 mb-2"><Fingerprint className="text-omega-orange"/> <span className="text-omega-orange font-bold uppercase tracking-widest text-sm">Indicator of Compromise</span></div>
                        <h2 className="text-2xl font-mono text-white mb-2 break-all">{selectedItem.value}</h2>
                        <div className="flex gap-2 mb-6"><span className="px-2 py-1 bg-white/10 rounded text-xs text-white/70 font-bold">{selectedItem.type}</span><span className="px-2 py-1 bg-red-500/10 text-red-500 rounded text-xs font-bold">{selectedItem.confidence} Confidence</span></div>
                        <div className="space-y-6 text-sm">
                           <div className="p-6 border border-white/10 rounded bg-white/5">
                               <div className="text-xs text-white/40 uppercase mb-4 font-bold border-b border-white/10 pb-2">Contextual Intelligence</div>
                               <div className="grid grid-cols-2 gap-y-4 gap-x-8">
                                   <div><div className="text-[10px] text-white/40 uppercase">Attributed Threat Actor</div><div className="text-white font-bold text-lg flex items-center gap-2">{selectedItem.threat} <ExternalLink size={12} className="text-white/30"/></div></div>
                                   <div><div className="text-[10px] text-white/40 uppercase">Country of Origin</div><div className="text-white font-bold text-lg">{selectedItem.country}</div></div>
                                   <div><div className="text-[10px] text-white/40 uppercase">First Seen</div><div className="text-white font-mono">{selectedItem.seen}</div></div>
                                   <div><div className="text-[10px] text-white/40 uppercase">Tags</div><div className="text-omega-orange font-mono">{selectedItem.tag}</div></div>
                               </div>
                           </div>
                           <div className="p-4 bg-omega-blue/10 border border-omega-blue/30 rounded text-center">
                               <div className="text-omega-blue font-bold mb-2">Enrichment Actions</div>
                               <div className="flex justify-center gap-4">
                                   <button className="px-3 py-1 bg-black/50 border border-omega-blue text-xs text-white hover:bg-omega-blue hover:text-black transition-colors rounded">Query VirusTotal</button>
                                   <button className="px-3 py-1 bg-black/50 border border-omega-blue text-xs text-white hover:bg-omega-blue hover:text-black transition-colors rounded">Whois Lookup</button>
                                   <button className="px-3 py-1 bg-black/50 border border-omega-blue text-xs text-white hover:bg-omega-blue hover:text-black transition-colors rounded">Block IP</button>
                               </div>
                           </div>
                        </div>
                        </>
                    )}

                </div>
             </motion.div>
          )}
          </AnimatePresence>
       </div>
    </div>
  );
};

// --- LOGO ---
const SidebarLogo = () => {
    return (
        <div className="h-28 flex items-center px-8 border-b border-white/5 gap-4">
            <div className="w-16 h-16 flex items-center justify-center">
                <img src="/logo.png" alt="RKH" className="w-full h-full object-contain filter drop-shadow-[0_0_5px_rgba(0,243,255,0.5)]" onError={(e) => { e.currentTarget.style.display = 'none'; e.currentTarget.nextSibling.style.display = 'flex'; }} />
                <div className="hidden w-16 h-16 bg-omega-cyan/10 rounded-lg items-center justify-center border border-omega-cyan shadow-[0_0_15px_rgba(0,243,255,0.3)]"><Hexagon className="text-omega-cyan" size={24} strokeWidth={2.5} /></div>
            </div>
            <div><div className="text-2xl font-black text-white tracking-tighter leading-none">RKH</div><div className="text-[10px] text-omega-cyan font-bold tracking-[0.2em]">THREAT INTELLIGENCE</div></div>
        </div>
    );
};

const SourceManager = ({ status, onRetest }) => (
    <div className="p-4 bg-white/5 border-t border-white/5 mt-auto">
        <div className="text-[10px] font-bold text-white/30 uppercase tracking-widest mb-4">Feed Status</div>
        <div className="space-y-2">
            {Object.entries(status).map(([k, s]) => (
                <div key={k} className="flex justify-between items-center text-xs">
                    <span className="uppercase text-white/60 font-mono">{k}</span>
                    <span className={clsx("font-bold px-2 py-0.5 rounded", s==="online"?"bg-green-500/20 text-green-500" : (s==="checking"?"bg-yellow-500/20 text-yellow-500":"bg-red-500/20 text-red-500"))}>{s}</span>
                </div>
            ))}
        </div>
        <button onClick={onRetest} className="w-full mt-4 py-2 bg-white/10 hover:bg-white/20 text-white text-xs font-bold rounded flex items-center justify-center gap-2 transition-colors"><RefreshCw size={12}/> Refresh Feeds</button>
    </div>
);

// --- LOADING SCREEN ---
type LoadingScreenProps = { progress: number; stage: string };

const LoadingScreen: React.FC<LoadingScreenProps> = ({ progress, stage }) => {
  const pct = Math.max(0, Math.min(100, Math.round(progress || 0)));

  return (
    <motion.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0 }}
      transition={{ duration: 0.35, ease: "easeOut" }}
      className="fixed inset-0 z-[99999] app-bg flex flex-col items-center justify-center px-6"
    >
      {/* Core mark */}
      <div className="relative flex items-center justify-center">
        <div className="absolute inset-0 rounded-full animate-ping opacity-20 border border-omega-cyan"></div>
        <div className="absolute inset-[-20px] rounded-full border border-omega-cyan/10 animate-[spin_4s_linear_infinite]"></div>
        <div className="absolute inset-[-40px] rounded-full border border-omega-cyan/5 animate-[spin_7s_linear_infinite_reverse]"></div>

        <div className="w-44 h-44 flex items-center justify-center relative">
          <img
            src="/logo.png"
            className="w-32 h-32 object-contain z-10 drop-shadow-[0_0_24px_rgba(33,230,255,0.22)]"
            onError={(e) => {
              e.currentTarget.style.display = "none";
            }}
          />
          <Hexagon className="text-omega-cyan absolute z-0 animate-spin-slow opacity-50" size={110} strokeWidth={1} />
        </div>
      </div>

      {/* Brand + stage */}
      <div className="mt-6 text-center">
        <div className="text-white/90 font-black tracking-[0.22em] uppercase text-sm">
          RKH THREAT INTELLIGENCE
        </div>
        <div className="mt-2 text-white/50 text-xs font-mono">
          {stage} <span className="text-white/40">â€¢</span> {pct}%
        </div>
      </div>

      {/* Intro video */}
      <div
        data-intro
        className="mt-7 w-[min(980px,94vw)] h-[min(520px,52vh)] rounded-2xl overflow-hidden border border-white/10 bg-black/40 backdrop-blur-sm shadow-[0_0_30px_rgba(33,230,255,0.12)]"
      >
        <div className="relative w-full h-full">
          <video
            className="w-full h-full object-cover"
            src="/intro.mp4"
            autoPlay
            muted
            loop
            playsInline
            preload="metadata"
            onError={(e) => {
              const box = (e.currentTarget.closest("[data-intro]") as HTMLElement | null);
              if (box) box.style.display = "none";
            }}
          />
          <div className="pointer-events-none absolute inset-0 ring-1 ring-white/10"></div>
          <div className="pointer-events-none absolute inset-0 bg-gradient-to-t from-black/65 via-transparent to-black/25"></div>
        </div>
      </div>

      {/* Progress */}
      <div className="mt-7 w-[min(980px,94vw)]">
        <div className="h-2 bg-white/10 rounded-full overflow-hidden">
          <motion.div
            className="h-full bg-omega-cyan shadow-[0_0_18px_rgba(33,230,255,0.35)]"
            initial={{ width: 0 }}
            animate={{ width: `${pct}%` }}
            transition={{ duration: 0.35, ease: "easeOut" }}
          />
        </div>
        <div className="mt-3 flex items-center justify-between text-[10px] text-white/35 font-mono">
          <span>Initializing</span>
          <span>v4.0.1 Enhanced Engine</span>
        </div>
      </div>
    </motion.div>
  );
};

// --- MAIN LAYOUT ---
export default function App() {
  const [view, setView] = useState("overview"); 
  const [mitigations, setMitigations] = useState({});
  const [selectedStation, setSelectedStation] = useState(null);
  const [investigatingAsset, setInvestigatingAsset] = useState(null);
  const [isInitializing, setIsInitializing] = useState(true);
  const [initProgress, setInitProgress] = useState(0);
  const [initStage, setInitStage] = useState("Booting Sentinel Engineâ€¦");
  const [globalSearch, setGlobalSearch] = useState("");

  // Hook for live data (RKHv7 Feature)
  const { threats, iocs, malware, status, refetch } = useThreatIntelligence();

  useEffect(() => {
    let mounted = true;
    const timers: any[] = [];

    const steps = [
      { p: 10, t: "Booting Sentinel Engineâ€¦" },
      { p: 25, t: "Loading UI modulesâ€¦" },
      { p: 45, t: "Connecting intel feedsâ€¦" },
      { p: 65, t: "Hydrating entity graphâ€¦" },
      { p: 82, t: "Starting live streamâ€¦" },
      { p: 100, t: "Ready" },
    ];

    let i = 0;
    const tick = () => {
      if (!mounted) return;
      const s = steps[i] || steps[steps.length - 1];
      setInitProgress(s.p);
      setInitStage(s.t);
      i += 1;

      if (i < steps.length) {
        timers.push(setTimeout(tick, i === 1 ? 650 : 520));
      } else {
        timers.push(setTimeout(() => mounted && setIsInitializing(false), 350));
      }
    };

    timers.push(setTimeout(tick, 150));
    return () => {
      mounted = false;
      timers.forEach((t) => clearTimeout(t));
    };
  }, []);

  const handleMitigate = (assetId, threatId, measure) => {
    setMitigations(prev => ({ ...prev, [assetId]: { threatId, measure, timestamp: new Date().toISOString() } }));
  };
  
  const handleSearch = (e) => {
     setGlobalSearch(e.target.value);
     if(e.target.value.length > 2) {
        setView("assets"); 
     }
  };

  const NavItem = ({id, icon:Icon, label}) => <button onClick={()=>setView(id)} className={clsx("w-full flex items-center gap-4 p-4 text-sm font-bold tracking-widest transition-all border-l-2", view===id?"border-omega-cyan text-omega-cyan bg-white/5":"border-transparent text-white/40 hover:text-white")}> <Icon size={20}/> <span>{label}</span> </button>;

  return (
    <AnimatePresence mode="wait" initial={false}>
      {isInitializing ? (
        <LoadingScreen key="loader" progress={initProgress} stage={initStage} />
      ) : (
        <motion.div
          key="app"
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.35, ease: "easeOut" }}
          className="flex h-screen overflow-hidden font-sans bg-omega-bg"
        >
      <nav className="w-80 h-full z-20 flex flex-col border-r border-white/5 bg-omega-panel/50 backdrop-blur-xl">
        <SidebarLogo />
        <div className="py-8 space-y-2 flex-1">
           <NavItem id="overview" icon={BarChart3} label="OVERVIEW" />
           <NavItem id="dashboard" icon={Globe} label="COMMAND MAP" />
           <NavItem id="assets" icon={Grid} label="ASSET INVENTORY" />
           <NavItem id="threats" icon={Database} label="THREAT DB" />
           <NavItem id="hunter" icon={MessageSquare} label="AI HUNTER" />
        </div>
        <SourceManager status={status} onRetest={refetch} />
      </nav>
      <main className="flex-1 relative z-10 flex flex-col bg-gradient-to-br from-omega-bg to-omega-panel">
        <header className="h-20 border-b border-white/5 flex justify-between items-center px-8 bg-transparent backdrop-blur-md">
           <div />
           <div className="flex items-center gap-4">
              <div className="relative">
                 <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-white/40" size={16} />
                 <input 
                    type="text" 
                    placeholder="Search entities, threats, observables..." 
                    className="pl-10 pr-4 py-2 w-96 bg-black/40 border border-white/10 rounded-full text-sm text-white focus:border-omega-cyan outline-none transition-all placeholder-white/30"
                    value={globalSearch}
                    onChange={handleSearch}
                 />
              </div>
           </div>
        </header>
        <div className="flex-1 overflow-hidden relative p-0">
          {view === "overview" && <OverviewDashboard setView={setView} onInvestigate={setInvestigatingAsset} threats={threats} malware={malware} iocs={iocs} />}
          {view === "dashboard" && <MapView mitigations={mitigations} onSelectStation={setSelectedStation} />}
          {view === "assets" && <AssetInventory mitigations={mitigations} onMitigate={handleMitigate} globalFilter={globalSearch} />}
          {view === "threats" && <ThreatDB threats={threats} iocs={iocs} malware={malware} />}
          {view === "hunter" && <HunterInterface />}
        </div>
      </main>
      <AnimatePresence>{selectedStation && <StationModal station={selectedStation} onClose={()=>setSelectedStation(null)} mitigations={mitigations} onMitigate={handleMitigate} />}</AnimatePresence>
      <AnimatePresence>{investigatingAsset && <MitigationModal asset={investigatingAsset} onClose={() => setInvestigatingAsset(null)} onMitigate={handleMitigate} />}</AnimatePresence>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
