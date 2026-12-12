import React, { useState, useEffect } from 'react';
import {
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Activity,
  Key,
  Hash,
  Network,
  Radar,
  Cpu,
  Clock,
  Info,
  Play,
  Copy,
  Check,
  Eye,
  EyeOff,
  Trash2,
  Printer,
  FileText,
  AlertTriangle,
  Lock,
  Unlock,
  Server,
  Layers,
  Code2
} from 'lucide-react';

interface ScanItem {
  id: number;
  target: string;
  scan_type: string;
  scan_date: string;
  duration: number;
  host_count: number;
  open_port_count: number;
  high_risk_count: number;
  medium_risk_count: number;
  low_risk_count: number;
  informational_count: number;
  hosts?: any[];
  ports?: any[];
  findings?: any[];
  services_analysis?: any[];
}

export default function App() {
  const [currentTab, setCurrentTab] = useState<string>('dashboard');
  const [isSetupComplete, setIsSetupComplete] = useState<boolean>(true);
  const [isAuthenticated, setIsAuthenticated] = useState<boolean>(true);
  const [username, setUsername] = useState<string>('admin');
  const [role, setRole] = useState<string>('Primary Security Administrator');

  // Setup form state
  const [setupUsername, setSetupUsername] = useState<string>('');
  const [setupPassword, setSetupPassword] = useState<string>('');
  const [setupConfirm, setSetupConfirm] = useState<string>('');
  const [setupError, setSetupError] = useState<string | null>(null);
  const [isSubmittingSetup, setIsSubmittingSetup] = useState<boolean>(false);

  // Login form state
  const [loginUsername, setLoginUsername] = useState<string>('');
  const [loginPassword, setLoginPassword] = useState<string>('');
  const [loginError, setLoginError] = useState<string | null>(null);
  const [isSubmittingLogin, setIsSubmittingLogin] = useState<boolean>(false);

  // Check auth and setup status from backend
  const checkAuthStatus = async () => {
    try {
      const res = await fetch('/api/auth/status');
      if (res.ok) {
        const data = await res.json();
        setIsSetupComplete(data.setup_complete);
        setIsAuthenticated(data.authenticated);
        if (data.username) setUsername(data.username);
        if (data.role) setRole(data.role);
      }
    } catch (err) {
      console.error('Auth check error:', err);
    }
  };

  // Dashboard Stats State
  const [stats, setStats] = useState({
    total_scans: 0,
    hosts_discovered: 0,
    open_ports: 0,
    services_detected: 0,
    high_risk: 0,
    medium_risk: 0,
    low_risk: 0,
    info_risk: 0,
    port_states: { open: 0, closed: 0, filtered: 0 },
    recent_scans: [] as ScanItem[],
    nmap_status: { installed: true, version: 'Nmap 7.93 (RFC 1918 Scope Enforced)' }
  });

  // Password Analyzer State
  const [passwordInput, setPasswordInput] = useState<string>('');
  const [showPassword, setShowPassword] = useState<boolean>(false);
  const [passwordResult, setPasswordResult] = useState<any>(null);

  // Hash Generator State
  const [hashInput, setHashInput] = useState<string>('NetSecureX_Auth_Token_2026');
  const [hashResults, setHashResults] = useState<any[]>([]);
  const [copiedAlgo, setCopiedAlgo] = useState<string | null>(null);

  // Scanner State
  const [scanTarget, setScanTarget] = useState<string>('127.0.0.1');
  const [scanProfile, setScanProfile] = useState<string>('quick');
  const [customPorts, setCustomPorts] = useState<string>('');
  const [authConfirmed, setAuthConfirmed] = useState<boolean>(false);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [latestScanResult, setLatestScanResult] = useState<any>(null);

  // Host Discovery State
  const [discoveryTarget, setDiscoveryTarget] = useState<string>('127.0.0.1');
  const [discoveryAuth, setDiscoveryAuth] = useState<boolean>(false);
  const [isDiscovering, setIsDiscovering] = useState<boolean>(false);
  const [discoveryResult, setDiscoveryResult] = useState<any>(null);
  const [discoveryError, setDiscoveryError] = useState<string | null>(null);

  // Scan History & Reports
  const [allScans, setAllScans] = useState<ScanItem[]>([]);
  const [historySearch, setHistorySearch] = useState<string>('');
  const [historyRiskFilter, setHistoryRiskFilter] = useState<string>('all');
  const [selectedReportScan, setSelectedReportScan] = useState<any>(null);

  // Python Test Suite Output
  const [isRunningPythonTests, setIsRunningPythonTests] = useState<boolean>(false);
  const [pythonTestOutput, setPythonTestOutput] = useState<string | null>(null);

  // Fetch initial stats, auth status, and scans
  const refreshData = async () => {
    try {
      await checkAuthStatus();
      const statsRes = await fetch('/api/dashboard/stats');
      if (statsRes.ok) {
        const statsData = await statsRes.json();
        setStats(statsData);
      }
      const scansRes = await fetch('/api/scans');
      if (scansRes.ok) {
        const scansData = await scansRes.json();
        setAllScans(scansData);
      }
    } catch (err) {
      console.error('Error fetching stats:', err);
    }
  };

  useEffect(() => {
    refreshData();
  }, []);

  // Live Password Analysis
  useEffect(() => {
    if (!passwordInput) {
      setPasswordResult(null);
      return;
    }
    const timer = setTimeout(async () => {
      try {
        const res = await fetch('/api/analyze-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ password: passwordInput })
        });
        if (res.ok) {
          const data = await res.json();
          setPasswordResult(data);
        }
      } catch (err) {
        console.error(err);
      }
    }, 100);
    return () => clearTimeout(timer);
  }, [passwordInput]);

  // Live Hash Generation
  useEffect(() => {
    const timer = setTimeout(async () => {
      try {
        const res = await fetch('/api/generate-hash', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ text: hashInput })
        });
        if (res.ok) {
          const data = await res.json();
          setHashResults(data.results);
        }
      } catch (err) {
        console.error(err);
      }
    }, 100);
    return () => clearTimeout(timer);
  }, [hashInput]);

  // Copy to clipboard helper
  const copyToClipboard = (text: string, algo: string) => {
    navigator.clipboard.writeText(text);
    setCopiedAlgo(algo);
    setTimeout(() => setCopiedAlgo(null), 1500);
  };

  // Run Network Port Scan
  const handleStartScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setScanError(null);

    if (!authConfirmed) {
      setScanError('MANDATORY SAFETY REQUIREMENT: You must confirm authorization before scanning.');
      return;
    }

    setIsScanning(true);
    try {
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target: scanTarget,
          scan_type: scanProfile,
          custom_ports: scanProfile === 'custom' ? customPorts : '',
          authorization_confirmed: true
        })
      });

      const data = await res.json();
      if (!res.ok || !data.success) {
        setScanError(data.error || 'Scan failed to execute.');
      } else {
        setLatestScanResult(data);
        refreshData();
      }
    } catch (err: any) {
      setScanError('Scanner network exception: ' + err.message);
    } finally {
      setIsScanning(false);
    }
  };

  // Run Host Discovery
  const handleHostDiscovery = async (e: React.FormEvent) => {
    e.preventDefault();
    setDiscoveryError(null);

    if (!discoveryAuth) {
      setDiscoveryError('Authorization confirmation required.');
      return;
    }

    setIsDiscovering(true);
    try {
      const res = await fetch('/api/discovery', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target: discoveryTarget,
          authorization_confirmed: true
        })
      });

      const data = await res.json();
      if (!res.ok || !data.success) {
        setDiscoveryError(data.error || 'Host discovery failed.');
      } else {
        setDiscoveryResult(data);
      }
    } catch (err: any) {
      setDiscoveryError(err.message);
    } finally {
      setIsDiscovering(false);
    }
  };

  // Run Python Automated Tests
  const handleRunPythonTests = async () => {
    setIsRunningPythonTests(true);
    setPythonTestOutput('Executing: python3 -m unittest discover -s netsecurex/tests -p "test_*.py" ...\n');
    try {
      const res = await fetch('/api/run-python-tests', { method: 'POST' });
      const data = await res.json();
      setPythonTestOutput(data.output || 'Tests finished with exit code ' + data.exit_code);
    } catch (err: any) {
      setPythonTestOutput('Test execution failed: ' + err.message);
    } finally {
      setIsRunningPythonTests(false);
    }
  };

  // Handle First-Run Administrator Account Setup
  const handleSetupSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSetupError(null);

    if (setupPassword !== setupConfirm) {
      setSetupError('Passwords do not match. Please verify your confirmation password.');
      return;
    }

    if (setupPassword.length < 10) {
      setSetupError('Password must be at least 10 characters.');
      return;
    }

    setIsSubmittingSetup(true);
    try {
      const res = await fetch('/api/auth/setup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: setupUsername,
          password: setupPassword,
          confirm_password: setupConfirm
        })
      });

      const data = await res.json();
      if (!res.ok || !data.success) {
        setSetupError(data.error || 'Setup failed.');
      } else {
        setIsSetupComplete(true);
        setIsAuthenticated(true);
        setUsername(data.user.username);
        setRole(data.user.role);
        setSetupPassword('');
        setSetupConfirm('');
        refreshData();
      }
    } catch (err: any) {
      setSetupError(err.message || 'Setup network error.');
    } finally {
      setIsSubmittingSetup(false);
    }
  };

  // Handle Administrator Login
  const handleLoginSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginError(null);

    setIsSubmittingLogin(true);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: loginUsername,
          password: loginPassword
        })
      });

      const data = await res.json();
      if (!res.ok || !data.success) {
        setLoginError(data.error || 'Authentication failed.');
      } else {
        setIsAuthenticated(true);
        setUsername(data.user.username);
        setRole(data.user.role);
        setLoginPassword('');
        refreshData();
      }
    } catch (err: any) {
      setLoginError(err.message || 'Authentication error.');
    } finally {
      setIsSubmittingLogin(false);
    }
  };

  // Handle Logout
  const handleLogout = async () => {
    try {
      await fetch('/api/auth/logout', { method: 'POST' });
      setIsAuthenticated(false);
      setUsername('');
      setRole('');
    } catch (err) {
      console.error(err);
    }
  };

  // Delete Scan from History
  const handleDeleteScan = async (id: number) => {
    if (confirm(`Delete scan record #${id} from the database?`)) {
      try {
        const res = await fetch(`/api/scans/${id}`, { method: 'DELETE' });
        if (res.ok) {
          refreshData();
        }
      } catch (err) {
        console.error(err);
      }
    }
  };

  // 1. If Setup is NOT complete (no administrator provisioned yet), render First-Run Setup View
  if (!isSetupComplete) {
    return (
      <div className="min-h-screen bg-[#0b0f19] text-slate-100 flex items-center justify-center p-4 font-sans">
        <div className="w-full max-w-md bg-[#162032] border border-slate-800 rounded-2xl p-6 sm:p-8 shadow-2xl space-y-6">
          <div className="text-center space-y-2">
            <div className="inline-flex p-3 bg-cyan-500/10 border border-cyan-500/30 rounded-2xl text-cyan-400 mb-1">
              <Shield className="w-8 h-8" />
            </div>
            <h1 className="text-xl font-bold text-white tracking-tight">Initial Administrator Setup</h1>
            <p className="text-xs text-slate-400">
              Provision the Primary Security Analyst Account for NetSecureX
            </p>
            <div className="inline-block px-3 py-1 bg-amber-500/10 border border-amber-500/30 rounded-full text-amber-400 text-[10px] font-mono uppercase font-semibold">
              <AlertTriangle className="w-3 h-3 inline mr-1 -mt-0.5" /> First-Run Provisioning
            </div>
          </div>

          <div className="p-3 bg-slate-900/80 border border-slate-800 rounded-xl text-xs text-slate-300 leading-relaxed">
            <strong className="text-cyan-400 block mb-0.5">Zero-Hardcoded Credentials:</strong>
            No default credentials exist. Enter your custom administrator username and password below. Your password will be securely salted and hashed via Werkzeug/PBKDF2. Plaintext is never stored.
          </div>

          <form onSubmit={handleSetupSubmit} className="space-y-4">
            <div>
              <label className="text-xs font-semibold text-slate-300 block mb-1">
                Administrator Username
              </label>
              <input
                type="text"
                value={setupUsername}
                onChange={e => setSetupUsername(e.target.value)}
                placeholder="e.g. secadmin"
                className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-cyan-500"
                required
                minLength={3}
                autoFocus
              />
            </div>

            <div>
              <label className="text-xs font-semibold text-slate-300 block mb-1">
                Master Administrator Password
              </label>
              <input
                type="password"
                value={setupPassword}
                onChange={e => setSetupPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-cyan-500"
                required
                minLength={10}
              />
              <span className="text-[10px] text-slate-500 font-mono block mt-1">
                Minimum 10 characters with uppercase, lowercase, numbers, or symbols.
              </span>
            </div>

            <div>
              <label className="text-xs font-semibold text-slate-300 block mb-1">
                Confirm Password
              </label>
              <input
                type="password"
                value={setupConfirm}
                onChange={e => setSetupConfirm(e.target.value)}
                placeholder="••••••••••••"
                className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-cyan-500"
                required
                minLength={10}
              />
            </div>

            {setupError && (
              <div className="p-3 bg-rose-500/20 border border-rose-500/30 text-rose-300 text-xs rounded-lg">
                {setupError}
              </div>
            )}

            <button
              type="submit"
              disabled={isSubmittingSetup}
              className="w-full bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold py-2.5 rounded-lg text-xs flex items-center justify-center space-x-1.5 transition-colors"
            >
              {isSubmittingSetup ? (
                <span>Provisioning Account...</span>
              ) : (
                <>
                  <Lock className="w-3.5 h-3.5" />
                  <span>Create Account & Lock Setup</span>
                </>
              )}
            </button>
          </form>
        </div>
      </div>
    );
  }

  // 2. If Setup IS complete but user is NOT authenticated, render Login View
  if (!isAuthenticated) {
    return (
      <div className="min-h-screen bg-[#0b0f19] text-slate-100 flex items-center justify-center p-4 font-sans">
        <div className="w-full max-w-md bg-[#162032] border border-slate-800 rounded-2xl p-6 sm:p-8 shadow-2xl space-y-6">
          <div className="text-center space-y-2">
            <div className="inline-flex p-3 bg-cyan-500/10 border border-cyan-500/30 rounded-2xl text-cyan-400 mb-1">
              <Shield className="w-8 h-8" />
            </div>
            <h1 className="text-xl font-bold text-white tracking-tight">Security Analyst Sign In</h1>
            <p className="text-xs text-slate-400">
              NetSecureX &bull; Network Security Assessment & Cyber Toolkit
            </p>
            <div className="inline-block px-3 py-1 bg-rose-500/10 border border-rose-500/30 rounded-full text-rose-400 text-[10px] font-mono uppercase font-semibold">
              <ShieldAlert className="w-3 h-3 inline mr-1 -mt-0.5" /> Authorized Use Only
            </div>
          </div>

          <form onSubmit={handleLoginSubmit} className="space-y-4">
            <div>
              <label className="text-xs font-semibold text-slate-300 block mb-1">
                Username
              </label>
              <input
                type="text"
                value={loginUsername}
                onChange={e => setLoginUsername(e.target.value)}
                placeholder="Enter provisioned username"
                className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-cyan-500"
                required
                autoFocus
              />
            </div>

            <div>
              <label className="text-xs font-semibold text-slate-300 block mb-1">
                Password
              </label>
              <input
                type="password"
                value={loginPassword}
                onChange={e => setLoginPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-cyan-500"
                required
              />
            </div>

            {loginError && (
              <div className="p-3 bg-rose-500/20 border border-rose-500/30 text-rose-300 text-xs rounded-lg">
                {loginError}
              </div>
            )}

            <button
              type="submit"
              disabled={isSubmittingLogin}
              className="w-full bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold py-2.5 rounded-lg text-xs flex items-center justify-center space-x-1.5 transition-colors"
            >
              {isSubmittingLogin ? (
                <span>Authenticating Session...</span>
              ) : (
                <>
                  <Unlock className="w-3.5 h-3.5" />
                  <span>Authenticate Session</span>
                </>
              )}
            </button>
          </form>

          <div className="p-3 bg-slate-900/60 border border-slate-800 rounded-xl text-[11px] text-slate-400 text-center">
            Credentials are cryptographically verified against salted password hashes. Plaintext passwords are never stored or logged.
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="flex h-screen bg-[#0b0f19] text-slate-100 overflow-hidden font-sans">
      {/* Sidebar Navigation */}
      <aside className="w-64 bg-[#111827] border-r border-slate-800 flex flex-col justify-between flex-shrink-0 z-20">
        <div>
          {/* Brand Header */}
          <div className="p-4 border-b border-slate-800 flex items-center space-x-3">
            <div className="p-2 bg-cyan-500/10 border border-cyan-500/30 rounded-xl text-cyan-400">
              <Shield className="w-6 h-6" />
            </div>
            <div>
              <div className="font-extrabold text-lg tracking-wide text-white flex items-center">
                NetSecure<span className="text-cyan-400">X</span>
              </div>
              <div className="text-[11px] text-slate-400 tracking-tight font-mono">
                Analyze • Assess • Secure
              </div>
            </div>
          </div>

          {/* Strict Safety Notice */}
          <div className="px-3 pt-3">
            <div className="p-2 bg-rose-500/10 border border-rose-500/20 rounded-lg text-rose-400 text-[11px] font-semibold flex items-center justify-center uppercase tracking-wider text-center">
              <ShieldAlert className="w-3.5 h-3.5 mr-1.5 flex-shrink-0" />
              Authorized Use Only
            </div>
          </div>

          {/* Navigation Links */}
          <nav className="p-3 space-y-1 text-sm font-medium">
            <button
              onClick={() => setCurrentTab('dashboard')}
              className={`w-full flex items-center px-3 py-2 rounded-lg transition-colors ${
                currentTab === 'dashboard'
                  ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
              }`}
            >
              <Activity className="w-4 h-4 mr-3" /> Dashboard
            </button>

            <div className="pt-3 pb-1 px-3 text-[10px] font-mono text-slate-500 uppercase tracking-wider">
              Cryptographic Tools
            </div>

            <button
              onClick={() => setCurrentTab('password-analyzer')}
              className={`w-full flex items-center px-3 py-2 rounded-lg transition-colors ${
                currentTab === 'password-analyzer'
                  ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
              }`}
            >
              <Key className="w-4 h-4 mr-3" /> Password Analyzer
            </button>

            <button
              onClick={() => setCurrentTab('hash-generator')}
              className={`w-full flex items-center px-3 py-2 rounded-lg transition-colors ${
                currentTab === 'hash-generator'
                  ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
              }`}
            >
              <Hash className="w-4 h-4 mr-3" /> Hash Generator
            </button>

            <div className="pt-3 pb-1 px-3 text-[10px] font-mono text-slate-500 uppercase tracking-wider">
              Network Recon & Audit
            </div>

            <button
              onClick={() => setCurrentTab('network-scanner')}
              className={`w-full flex items-center px-3 py-2 rounded-lg transition-colors ${
                currentTab === 'network-scanner'
                  ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
              }`}
            >
              <Network className="w-4 h-4 mr-3" /> Network Scanner
            </button>

            <button
              onClick={() => setCurrentTab('host-discovery')}
              className={`w-full flex items-center px-3 py-2 rounded-lg transition-colors ${
                currentTab === 'host-discovery'
                  ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
              }`}
            >
              <Radar className="w-4 h-4 mr-3" /> Host Discovery
            </button>

            <button
              onClick={() => setCurrentTab('service-analysis')}
              className={`w-full flex items-center px-3 py-2 rounded-lg transition-colors ${
                currentTab === 'service-analysis'
                  ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
              }`}
            >
              <Cpu className="w-4 h-4 mr-3" /> Service Analysis
            </button>

            <button
              onClick={() => setCurrentTab('security-assessment')}
              className={`w-full flex items-center px-3 py-2 rounded-lg transition-colors ${
                currentTab === 'security-assessment'
                  ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
              }`}
            >
              <ShieldCheck className="w-4 h-4 mr-3" /> Security Assessment
            </button>

            <div className="pt-3 pb-1 px-3 text-[10px] font-mono text-slate-500 uppercase tracking-wider">
              Logs & Verification
            </div>

            <button
              onClick={() => setCurrentTab('history')}
              className={`w-full flex items-center px-3 py-2 rounded-lg transition-colors ${
                currentTab === 'history'
                  ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
              }`}
            >
              <Clock className="w-4 h-4 mr-3" /> Scan History
            </button>

            <button
              onClick={() => setCurrentTab('python-tests')}
              className={`w-full flex items-center px-3 py-2 rounded-lg transition-colors ${
                currentTab === 'python-tests'
                  ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
              }`}
            >
              <Code2 className="w-4 h-4 mr-3" /> Python Architecture & Tests
            </button>

            <button
              onClick={() => setCurrentTab('about')}
              className={`w-full flex items-center px-3 py-2 rounded-lg transition-colors ${
                currentTab === 'about'
                  ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
              }`}
            >
              <Info className="w-4 h-4 mr-3" /> About NetSecureX
            </button>
          </nav>
        </div>

        {/* User / Session Footer */}
        <div className="p-3 border-t border-slate-800">
          <div className="p-2.5 bg-slate-900/60 rounded-xl flex items-center justify-between">
            <div className="flex items-center space-x-2.5">
              <div className="w-8 h-8 rounded-lg bg-cyan-500/20 text-cyan-400 flex items-center justify-center font-bold text-xs">
                {username[0]?.toUpperCase() || 'A'}
              </div>
              <div className="text-xs">
                <div className="font-semibold text-slate-200">{username}</div>
                <div className="text-[10px] text-slate-500">{role}</div>
              </div>
            </div>
            <button
              onClick={handleLogout}
              className="p-1.5 text-slate-400 hover:text-rose-400 rounded-lg hover:bg-slate-800 transition-colors"
              title="End Analyst Session"
            >
              <Unlock className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        {/* Top Header */}
        <header className="h-14 bg-[#111827] border-b border-slate-800 flex items-center justify-between px-6 z-10">
          <div className="flex items-center space-x-3">
            <Terminal className="w-4 h-4 text-cyan-400" />
            <span className="text-sm font-medium text-slate-300">
              Lab Console <span className="text-slate-600">/</span>{' '}
              <span className="text-slate-100 capitalize">{currentTab.replace('-', ' ')}</span>
            </span>
          </div>

          <div className="flex items-center space-x-3">
            <div className="flex items-center space-x-2 text-xs font-mono text-slate-400 bg-slate-900/80 px-3 py-1.5 rounded-lg border border-slate-800">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span>
              <span>Scope: Localhost & Private Subnets</span>
            </div>

            <button
              onClick={() => {
                setScanTarget('127.0.0.1');
                setCurrentTab('network-scanner');
              }}
              className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold px-3 py-1.5 rounded-lg text-xs flex items-center space-x-1.5 transition-colors shadow-sm shadow-cyan-500/20"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              <span>Launch Scan</span>
            </button>
          </div>
        </header>

        {/* Scrollable Main View */}
        <main className="flex-1 overflow-y-auto p-6 bg-[#0b0f19]">
          {/* TAB 1: DASHBOARD */}
          {currentTab === 'dashboard' && (
            <div className="space-y-6 max-w-7xl mx-auto">
              {/* Nmap Engine Status Banner */}
              <div className="bg-[#162032] border border-slate-800 rounded-xl p-4 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
                <div className="flex items-center space-x-3">
                  <div className="p-2.5 bg-emerald-500/10 border border-emerald-500/30 rounded-xl text-emerald-400">
                    <ShieldCheck className="w-5 h-5" />
                  </div>
                  <div>
                    <div className="text-sm font-bold text-white flex items-center">
                      Nmap Security Reconnaissance Engine
                      <span className="ml-2 text-[10px] bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 px-2 py-0.5 rounded-full font-mono">
                        OPERATIONAL
                      </span>
                    </div>
                    <div className="text-xs text-slate-400 font-mono mt-0.5">
                      {stats.nmap_status.version}
                    </div>
                  </div>
                </div>
                <div className="flex items-center space-x-2">
                  <div className="text-xs font-mono bg-rose-500/10 border border-rose-500/30 text-rose-400 px-3 py-1 rounded-lg">
                    STRICT BOUNDARY: 127.0.0.1 • 10.0.0.0/8 • 172.16.0.0/12 • 192.168.0.0/16
                  </div>
                </div>
              </div>

              {/* Top Key Metrics Cards */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div className="bg-[#162032] border border-slate-800 rounded-xl p-4 hover:border-slate-700 transition-colors">
                  <div className="text-xs font-mono text-slate-400 uppercase tracking-wider">Total Scans</div>
                  <div className="text-2xl font-bold font-mono text-white mt-1">{stats.total_scans}</div>
                  <div className="text-[11px] text-slate-500 mt-1">Logged in SQLite database</div>
                </div>

                <div className="bg-[#162032] border border-slate-800 rounded-xl p-4 hover:border-slate-700 transition-colors">
                  <div className="text-xs font-mono text-slate-400 uppercase tracking-wider">Hosts Discovered</div>
                  <div className="text-2xl font-bold font-mono text-cyan-400 mt-1">{stats.hosts_discovered}</div>
                  <div className="text-[11px] text-slate-500 mt-1">Unique active IP targets</div>
                </div>

                <div className="bg-[#162032] border border-slate-800 rounded-xl p-4 hover:border-slate-700 transition-colors">
                  <div className="text-xs font-mono text-slate-400 uppercase tracking-wider">Open Ports</div>
                  <div className="text-2xl font-bold font-mono text-emerald-400 mt-1">{stats.open_ports}</div>
                  <div className="text-[11px] text-slate-500 mt-1">Active listening sockets</div>
                </div>

                <div className="bg-[#162032] border border-slate-800 rounded-xl p-4 hover:border-slate-700 transition-colors">
                  <div className="text-xs font-mono text-slate-400 uppercase tracking-wider">Services Detected</div>
                  <div className="text-2xl font-bold font-mono text-indigo-400 mt-1">{stats.services_detected}</div>
                  <div className="text-[11px] text-slate-500 mt-1">Identified application protocols</div>
                </div>
              </div>

              {/* Risk Distribution Cards */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="bg-[#162032] border-l-4 border-rose-500 border border-slate-800 rounded-xl p-4">
                  <div className="flex justify-between items-start">
                    <div>
                      <div className="text-xs font-bold text-rose-400 uppercase tracking-wide">High Risk Findings</div>
                      <div className="text-2xl font-bold font-mono text-rose-400 mt-1">{stats.high_risk}</div>
                    </div>
                    <span className="p-2 bg-rose-500/10 rounded-lg text-rose-400">
                      <ShieldAlert className="w-5 h-5" />
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400 mt-2">Cleartext protocols (Telnet, unencrypted admin)</div>
                </div>

                <div className="bg-[#162032] border-l-4 border-amber-500 border border-slate-800 rounded-xl p-4">
                  <div className="flex justify-between items-start">
                    <div>
                      <div className="text-xs font-bold text-amber-400 uppercase tracking-wide">Medium Risk Findings</div>
                      <div className="text-2xl font-bold font-mono text-amber-400 mt-1">{stats.medium_risk}</div>
                    </div>
                    <span className="p-2 bg-amber-500/10 rounded-lg text-amber-400">
                      <AlertTriangle className="w-5 h-5" />
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400 mt-2">FTP services, broad attack surfaces (&ge;5 ports)</div>
                </div>

                <div className="bg-[#162032] border-l-4 border-cyan-500 border border-slate-800 rounded-xl p-4">
                  <div className="flex justify-between items-start">
                    <div>
                      <div className="text-xs font-bold text-cyan-400 uppercase tracking-wide">Low / Informational</div>
                      <div className="text-2xl font-bold font-mono text-cyan-400 mt-1">{stats.low_risk + stats.info_risk}</div>
                    </div>
                    <span className="p-2 bg-cyan-500/10 rounded-lg text-cyan-400">
                      <Info className="w-5 h-5" />
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400 mt-2">Standard HTTP, SSH daemon exposure, unknown banners</div>
                </div>
              </div>

              {/* Charts Section */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* Chart 1: Risk Distribution */}
                <div className="bg-[#162032] border border-slate-800 rounded-xl p-5">
                  <div className="flex justify-between items-center mb-4">
                    <div>
                      <h3 className="font-bold text-sm text-white">Risk Distribution</h3>
                      <p className="text-xs text-slate-400">Deterministic rule-based classification</p>
                    </div>
                    <span className="text-[10px] font-mono text-cyan-400 bg-cyan-500/10 border border-cyan-500/30 px-2 py-0.5 rounded">
                      NSX-Matrix
                    </span>
                  </div>

                  <div className="space-y-3 pt-2">
                    <div>
                      <div className="flex justify-between text-xs mb-1 font-mono">
                        <span className="text-rose-400">High Risk ({stats.high_risk})</span>
                        <span className="text-slate-400">
                          {stats.high_risk + stats.medium_risk + stats.low_risk + stats.info_risk > 0
                            ? Math.round(
                                (stats.high_risk /
                                  (stats.high_risk + stats.medium_risk + stats.low_risk + stats.info_risk)) *
                                  100
                              )
                            : 0}
                          %
                        </span>
                      </div>
                      <div className="w-full bg-slate-800 h-2 rounded-full overflow-hidden">
                        <div
                          className="bg-rose-500 h-full rounded-full transition-all duration-500"
                          style={{
                            width: `${
                              stats.high_risk + stats.medium_risk + stats.low_risk + stats.info_risk > 0
                                ? (stats.high_risk /
                                    (stats.high_risk + stats.medium_risk + stats.low_risk + stats.info_risk)) *
                                  100
                                : 0
                            }%`
                          }}
                        ></div>
                      </div>
                    </div>

                    <div>
                      <div className="flex justify-between text-xs mb-1 font-mono">
                        <span className="text-amber-400">Medium Risk ({stats.medium_risk})</span>
                        <span className="text-slate-400">
                          {stats.high_risk + stats.medium_risk + stats.low_risk + stats.info_risk > 0
                            ? Math.round(
                                (stats.medium_risk /
                                  (stats.high_risk + stats.medium_risk + stats.low_risk + stats.info_risk)) *
                                  100
                              )
                            : 0}
                          %
                        </span>
                      </div>
                      <div className="w-full bg-slate-800 h-2 rounded-full overflow-hidden">
                        <div
                          className="bg-amber-500 h-full rounded-full transition-all duration-500"
                          style={{
                            width: `${
                              stats.high_risk + stats.medium_risk + stats.low_risk + stats.info_risk > 0
                                ? (stats.medium_risk /
                                    (stats.high_risk + stats.medium_risk + stats.low_risk + stats.info_risk)) *
                                  100
                                : 0
                            }%`
                          }}
                        ></div>
                      </div>
                    </div>

                    <div>
                      <div className="flex justify-between text-xs mb-1 font-mono">
                        <span className="text-cyan-400">Low Risk ({stats.low_risk})</span>
                        <span className="text-slate-400">
                          {stats.high_risk + stats.medium_risk + stats.low_risk + stats.info_risk > 0
                            ? Math.round(
                                (stats.low_risk /
                                  (stats.high_risk + stats.medium_risk + stats.low_risk + stats.info_risk)) *
                                  100
                              )
                            : 0}
                          %
                        </span>
                      </div>
                      <div className="w-full bg-slate-800 h-2 rounded-full overflow-hidden">
                        <div
                          className="bg-cyan-500 h-full rounded-full transition-all duration-500"
                          style={{
                            width: `${
                              stats.high_risk + stats.medium_risk + stats.low_risk + stats.info_risk > 0
                                ? (stats.low_risk /
                                    (stats.high_risk + stats.medium_risk + stats.low_risk + stats.info_risk)) *
                                  100
                                : 0
                            }%`
                          }}
                        ></div>
                      </div>
                    </div>

                    <div>
                      <div className="flex justify-between text-xs mb-1 font-mono">
                        <span className="text-slate-400">Informational ({stats.info_risk})</span>
                        <span className="text-slate-400">
                          {stats.high_risk + stats.medium_risk + stats.low_risk + stats.info_risk > 0
                            ? Math.round(
                                (stats.info_risk /
                                  (stats.high_risk + stats.medium_risk + stats.low_risk + stats.info_risk)) *
                                  100
                              )
                            : 100}
                          %
                        </span>
                      </div>
                      <div className="w-full bg-slate-800 h-2 rounded-full overflow-hidden">
                        <div
                          className="bg-slate-500 h-full rounded-full transition-all duration-500"
                          style={{
                            width: `${
                              stats.high_risk + stats.medium_risk + stats.low_risk + stats.info_risk > 0
                                ? (stats.info_risk /
                                    (stats.high_risk + stats.medium_risk + stats.low_risk + stats.info_risk)) *
                                  100
                                : 100
                            }%`
                          }}
                        ></div>
                      </div>
                    </div>
                  </div>
                </div>

                {/* Chart 2: Port State Distribution */}
                <div className="bg-[#162032] border border-slate-800 rounded-xl p-5">
                  <div className="flex justify-between items-center mb-4">
                    <div>
                      <h3 className="font-bold text-sm text-white">Port State Distribution</h3>
                      <p className="text-xs text-slate-400">Empirical Nmap socket observations</p>
                    </div>
                    <span className="text-[10px] font-mono text-emerald-400 bg-emerald-500/10 border border-emerald-500/30 px-2 py-0.5 rounded">
                      TCP Telemetry
                    </span>
                  </div>

                  <div className="grid grid-cols-3 gap-3 pt-2">
                    <div className="bg-slate-900/60 p-3 rounded-lg border border-slate-800 text-center">
                      <div className="text-xs font-mono text-emerald-400">OPEN</div>
                      <div className="text-xl font-bold font-mono text-white mt-1">{stats.open_ports}</div>
                      <div className="text-[10px] text-slate-500 mt-1">Listening Daemons</div>
                    </div>

                    <div className="bg-slate-900/60 p-3 rounded-lg border border-slate-800 text-center">
                      <div className="text-xs font-mono text-rose-400">CLOSED</div>
                      <div className="text-xl font-bold font-mono text-white mt-1">
                        {stats.port_states.closed}
                      </div>
                      <div className="text-[10px] text-slate-500 mt-1">RST Responded</div>
                    </div>

                    <div className="bg-slate-900/60 p-3 rounded-lg border border-slate-800 text-center">
                      <div className="text-xs font-mono text-amber-400">FILTERED</div>
                      <div className="text-xl font-bold font-mono text-white mt-1">
                        {stats.port_states.filtered}
                      </div>
                      <div className="text-[10px] text-slate-500 mt-1">Firewall Blocked</div>
                    </div>
                  </div>

                  <div className="mt-4 p-3 bg-slate-900/40 rounded-lg border border-slate-800 text-xs text-slate-400 flex items-center justify-between">
                    <span className="flex items-center">
                      <Shield className="w-3.5 h-3.5 text-cyan-400 mr-1.5" />
                      Zero-Telemetry Local Storage
                    </span>
                    <span className="font-mono text-slate-500 text-[10px]">SQLite DAO Engine</span>
                  </div>
                </div>
              </div>

              {/* Recent Scan Activity Table */}
              <div className="bg-[#162032] border border-slate-800 rounded-xl p-5">
                <div className="flex justify-between items-center mb-4">
                  <div>
                    <h3 className="font-bold text-sm text-white">Recent Audit Activity</h3>
                    <p className="text-xs text-slate-400">Stored scan records from SQLite</p>
                  </div>
                  <button
                    onClick={() => setCurrentTab('history')}
                    className="text-xs text-cyan-400 hover:text-cyan-300 font-medium"
                  >
                    View Full Audit History &rarr;
                  </button>
                </div>

                {allScans.length > 0 ? (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs font-mono">
                      <thead>
                        <tr className="border-b border-slate-800 text-slate-400 uppercase text-[10px] tracking-wider">
                          <th className="pb-2.5">ID</th>
                          <th className="pb-2.5">Target Host</th>
                          <th className="pb-2.5">Profile</th>
                          <th className="pb-2.5">Timestamp</th>
                          <th className="pb-2.5">Duration</th>
                          <th className="pb-2.5">Open Ports</th>
                          <th className="pb-2.5">Risk Findings</th>
                          <th className="pb-2.5 text-right">Report</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {allScans.slice(0, 5).map(s => (
                          <tr key={s.id} className="hover:bg-slate-800/30 transition-colors">
                            <td className="py-2.5 text-cyan-400 font-bold">#{s.id}</td>
                            <td className="py-2.5 text-slate-200">{s.target}</td>
                            <td className="py-2.5">
                              <span className="bg-slate-800 text-slate-300 px-2 py-0.5 rounded text-[10px] uppercase">
                                {s.scan_type}
                              </span>
                            </td>
                            <td className="py-2.5 text-slate-400">{s.scan_date}</td>
                            <td className="py-2.5 text-slate-300">{s.duration}s</td>
                            <td className="py-2.5">
                              <span className="bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 px-2 py-0.5 rounded text-[10px]">
                                {s.open_port_count} OPEN
                              </span>
                            </td>
                            <td className="py-2.5">
                              <div className="flex space-x-1">
                                {s.high_risk_count > 0 && (
                                  <span className="bg-rose-500 text-white px-1.5 py-0.2 rounded text-[10px]">
                                    H:{s.high_risk_count}
                                  </span>
                                )}
                                {s.medium_risk_count > 0 && (
                                  <span className="bg-amber-500 text-slate-950 px-1.5 py-0.2 rounded text-[10px]">
                                    M:{s.medium_risk_count}
                                  </span>
                                )}
                                {s.high_risk_count === 0 && s.medium_risk_count === 0 && (
                                  <span className="bg-emerald-500/20 text-emerald-400 px-1.5 py-0.2 rounded text-[10px]">
                                    SECURE
                                  </span>
                                )}
                              </div>
                            </td>
                            <td className="py-2.5 text-right">
                              <button
                                onClick={() => {
                                  setSelectedReportScan(s);
                                  setCurrentTab('report-view');
                                }}
                                className="text-cyan-400 hover:text-cyan-300 underline font-sans text-xs"
                              >
                                View Report
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="text-center py-8 border border-dashed border-slate-800 rounded-xl">
                    <Shield className="w-8 h-8 text-slate-600 mx-auto mb-2" />
                    <p className="text-sm font-medium text-slate-300">No scans logged yet</p>
                    <p className="text-xs text-slate-500 mt-1">
                      Execute an authorized scan against localhost or a private lab subnet.
                    </p>
                    <button
                      onClick={() => setCurrentTab('network-scanner')}
                      className="mt-3 bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-400 border border-cyan-500/30 px-3 py-1.5 rounded-lg text-xs font-semibold"
                    >
                      Start First Scan
                    </button>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 2: PASSWORD STRENGTH ANALYZER */}
          {currentTab === 'password-analyzer' && (
            <div className="max-w-5xl mx-auto space-y-6">
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* Input Card */}
                <div className="bg-[#162032] border border-slate-800 rounded-xl p-6 flex flex-col justify-between">
                  <div>
                    <div className="flex justify-between items-center mb-3">
                      <h2 className="text-base font-bold text-white flex items-center">
                        <Key className="w-5 h-5 text-cyan-400 mr-2" /> Password Entropy Engine
                      </h2>
                      <span className="text-[10px] font-mono text-emerald-400 bg-emerald-500/10 border border-emerald-500/30 px-2 py-0.5 rounded">
                        Zero-Retention Memory
                      </span>
                    </div>

                    <p className="text-xs text-slate-400 mb-4">
                      Evaluates character diversity, Shannon entropy approximation, repeated strings, keyboard walks, and dictionary patterns.
                    </p>

                    <div className="space-y-3">
                      <label className="text-xs font-semibold text-slate-300">Candidate Credential</label>
                      <div className="relative">
                        <input
                          type={showPassword ? 'text' : 'password'}
                          value={passwordInput}
                          onChange={e => setPasswordInput(e.target.value)}
                          placeholder="Type candidate password here..."
                          className="w-full bg-slate-900 border border-slate-700 rounded-lg px-4 py-2.5 text-sm font-mono text-white focus:outline-none focus:border-cyan-500 pr-20"
                        />
                        <div className="absolute right-2 top-2 flex items-center space-x-1">
                          <button
                            type="button"
                            onClick={() => setShowPassword(!showPassword)}
                            className="p-1.5 text-slate-400 hover:text-white rounded"
                            title="Toggle visibility"
                          >
                            {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                          </button>
                          <button
                            type="button"
                            onClick={() => setPasswordInput('')}
                            className="p-1.5 text-rose-400 hover:text-rose-300 rounded"
                            title="Clear memory"
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
                        </div>
                      </div>
                    </div>

                    {/* Visual Strength Meter */}
                    <div className="mt-5 space-y-2">
                      <div className="flex justify-between items-center text-xs font-mono">
                        <span className="text-slate-400">Strength Category:</span>
                        <span
                          className={`font-bold px-2 py-0.5 rounded text-[11px] ${
                            passwordResult?.category === 'VERY STRONG'
                              ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'
                              : passwordResult?.category === 'STRONG'
                              ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/30'
                              : passwordResult?.category === 'MEDIUM'
                              ? 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
                              : passwordResult?.category === 'WEAK'
                              ? 'bg-orange-500/20 text-orange-300 border border-orange-500/30'
                              : 'bg-rose-500/20 text-rose-300 border border-rose-500/30'
                          }`}
                        >
                          {passwordResult?.category || 'NO INPUT'}
                        </span>
                      </div>

                      <div className="w-full bg-slate-800 h-3 rounded-full overflow-hidden p-0.5">
                        <div
                          className={`h-full rounded-full transition-all duration-300 ${
                            passwordResult?.score >= 88
                              ? 'bg-emerald-400'
                              : passwordResult?.score >= 70
                              ? 'bg-cyan-400'
                              : passwordResult?.score >= 50
                              ? 'bg-amber-400'
                              : 'bg-rose-500'
                          }`}
                          style={{ width: `${passwordResult?.score || 0}%` }}
                        ></div>
                      </div>

                      <div className="flex justify-between items-center text-[11px] font-mono text-slate-500 pt-1">
                        <span>Score: <strong className="text-slate-200">{passwordResult?.score || 0}</strong>/100</span>
                        <span>Entropy: <strong className="text-cyan-400">{passwordResult?.entropy_bits || 0}</strong> bits</span>
                      </div>
                    </div>
                  </div>

                  {/* Complexity Checklist */}
                  <div className="mt-6 pt-4 border-t border-slate-800 grid grid-cols-2 gap-2 text-xs">
                    <div className={`flex items-center ${passwordResult?.length >= 12 ? 'text-emerald-400 font-semibold' : 'text-slate-500'}`}>
                      <Check className="w-3.5 h-3.5 mr-1.5" /> Length (12+ Chars)
                    </div>
                    <div className={`flex items-center ${passwordResult?.has_uppercase ? 'text-emerald-400 font-semibold' : 'text-slate-500'}`}>
                      <Check className="w-3.5 h-3.5 mr-1.5" /> Uppercase [A-Z]
                    </div>
                    <div className={`flex items-center ${passwordResult?.has_lowercase ? 'text-emerald-400 font-semibold' : 'text-slate-500'}`}>
                      <Check className="w-3.5 h-3.5 mr-1.5" /> Lowercase [a-z]
                    </div>
                    <div className={`flex items-center ${passwordResult?.has_numbers ? 'text-emerald-400 font-semibold' : 'text-slate-500'}`}>
                      <Check className="w-3.5 h-3.5 mr-1.5" /> Numbers [0-9]
                    </div>
                    <div className={`flex items-center ${passwordResult?.has_special ? 'text-emerald-400 font-semibold' : 'text-slate-500'}`}>
                      <Check className="w-3.5 h-3.5 mr-1.5" /> Symbols [!@#$]
                    </div>
                    <div className={`flex items-center ${passwordResult && !passwordResult.has_repeated && !passwordResult.has_sequential ? 'text-emerald-400 font-semibold' : 'text-slate-500'}`}>
                      <Check className="w-3.5 h-3.5 mr-1.5" /> No Predictable Patterns
                    </div>
                  </div>
                </div>

                {/* Suggestions & Guidance Card */}
                <div className="bg-[#162032] border border-slate-800 rounded-xl p-6 flex flex-col justify-between">
                  <div>
                    <h3 className="text-base font-bold text-white mb-2 flex items-center">
                      <ShieldCheck className="w-5 h-5 text-emerald-400 mr-2" /> Security Recommendations
                    </h3>
                    <p className="text-xs text-slate-400 mb-4">
                      Defensive hardening advice based on NIST SP 800-63B password guidelines.
                    </p>

                    <div className="space-y-2">
                      {passwordResult?.suggestions?.map((s: string, idx: number) => (
                        <div
                          key={idx}
                          className={`p-3 rounded-lg border text-xs flex items-start space-x-2.5 ${
                            s.includes('Excellent')
                              ? 'bg-emerald-500/10 border-emerald-500/20 text-emerald-300'
                              : 'bg-slate-900 border-slate-800 text-slate-300'
                          }`}
                        >
                          <Info className={`w-4 h-4 mt-0.5 flex-shrink-0 ${s.includes('Excellent') ? 'text-emerald-400' : 'text-amber-400'}`} />
                          <span>{s}</span>
                        </div>
                      )) || (
                        <div className="text-xs text-slate-500 p-4 border border-dashed border-slate-800 rounded-lg text-center">
                          Enter a password to inspect entropy and actionable security recommendations.
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="mt-6 pt-4 border-t border-slate-800 bg-slate-900/60 p-3 rounded-lg border border-slate-800">
                    <div className="text-[11px] font-semibold text-slate-300 mb-1 flex items-center">
                      <Lock className="w-3.5 h-3.5 text-cyan-400 mr-1.5" />
                      Academic Privacy & Memory Guarantee
                    </div>
                    <p className="text-[11px] text-slate-400 leading-relaxed">
                      Passwords entered into this analyzer are processed strictly within memory. They are <strong>never</strong> logged, written to SQLite, transmitted across external APIs, or persisted.
                    </p>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* TAB 3: CRYPTOGRAPHIC HASH GENERATOR */}
          {currentTab === 'hash-generator' && (
            <div className="max-w-5xl mx-auto space-y-6">
              {/* Input Payload */}
              <div className="bg-[#162032] border border-slate-800 rounded-xl p-6">
                <div className="flex justify-between items-center mb-2">
                  <h2 className="text-base font-bold text-white flex items-center">
                    <Hash className="w-5 h-5 text-cyan-400 mr-2" /> Cryptographic Hash Generator
                  </h2>
                  <span className="text-xs font-mono text-slate-400">
                    Input Length: <strong className="text-cyan-400">{hashInput.length}</strong> bytes
                  </span>
                </div>
                <p className="text-xs text-slate-400 mb-3">
                  Computes fixed-length one-way message digests across modern and legacy cryptographic algorithms.
                </p>

                <textarea
                  value={hashInput}
                  onChange={e => setHashInput(e.target.value)}
                  rows={2}
                  placeholder="Enter text payload to hash..."
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg p-3 text-sm font-mono text-cyan-300 focus:outline-none focus:border-cyan-500"
                ></textarea>

                <div className="flex justify-between items-center mt-2">
                  <span className="text-[11px] font-mono text-slate-500">Live hashlib digest computation</span>
                  <button
                    onClick={() => setHashInput('')}
                    className="text-xs text-slate-400 hover:text-slate-200"
                  >
                    Clear Input
                  </button>
                </div>
              </div>

              {/* Theory Notice */}
              <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 flex items-start space-x-3 text-xs text-slate-300">
                <Info className="w-5 h-5 text-cyan-400 flex-shrink-0 mt-0.5" />
                <div>
                  <strong className="text-white font-semibold">Educational Cybersecurity Principle:</strong>{' '}
                  Hashing is a one-way transformation producing a deterministic fixed-length digest from variable-length input. Hashing is fundamentally different from encryption because a cryptographic hash cannot be reversed or decrypted. Fast algorithms (like SHA-256) are standard for file integrity and signatures, but password storage requires slow, memory-hard key derivation (Argon2, bcrypt, PBKDF2).
                </div>
              </div>

              {/* 4 Cards: MD5, SHA-1, SHA-256, SHA-512 */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {hashResults.map((item, idx) => (
                  <div
                    key={idx}
                    className={`bg-[#162032] border rounded-xl p-5 flex flex-col justify-between ${
                      item.status === 'LEGACY'
                        ? 'border-l-4 border-l-rose-500 border-slate-800'
                        : 'border-l-4 border-l-emerald-500 border-slate-800'
                    }`}
                  >
                    <div>
                      <div className="flex justify-between items-center mb-2">
                        <span className="font-bold font-mono text-sm text-white">{item.algorithm}</span>
                        <span
                          className={`text-[10px] font-mono px-2 py-0.5 rounded font-bold ${
                            item.status === 'LEGACY'
                              ? 'bg-rose-500/10 text-rose-400 border border-rose-500/30'
                              : 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30'
                          }`}
                        >
                          {item.status} ({item.bits} bits)
                        </span>
                      </div>

                      <div className="my-2 relative">
                        <input
                          type="text"
                          readOnly
                          value={item.hash}
                          className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-cyan-300 pr-10 focus:outline-none"
                        />
                        <button
                          onClick={() => copyToClipboard(item.hash, item.algorithm)}
                          className="absolute right-2 top-2 p-1 text-slate-400 hover:text-white rounded"
                          title="Copy digest"
                        >
                          {copiedAlgo === item.algorithm ? (
                            <Check className="w-3.5 h-3.5 text-emerald-400" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </div>

                      <p className="text-xs text-slate-400 mt-2 leading-relaxed">{item.info}</p>
                    </div>

                    <div className="text-[10px] font-mono text-slate-500 mt-3 pt-2 border-t border-slate-800">
                      Digest Length: {item.length} characters (hex)
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* TAB 4: NMAP NETWORK PORT SCANNER */}
          {currentTab === 'network-scanner' && (
            <div className="max-w-6xl mx-auto space-y-6">
              {/* Mandatory Authorization Banner */}
              <div className="bg-rose-500/10 border border-rose-500/30 rounded-xl p-4 flex items-start space-x-3 text-rose-300 text-xs">
                <ShieldAlert className="w-5 h-5 flex-shrink-0 text-rose-400 mt-0.5" />
                <div>
                  <strong className="text-rose-200 font-bold uppercase tracking-wider block">
                    AUTHORIZED USE ONLY — LAB SCOPE ENFORCEMENT
                  </strong>
                  This module safely executes Nmap via argument lists (never shell string concatenation). It is strictly restricted to loopback (<code>127.0.0.1</code>) and private RFC 1918 subnets (<code>10.0.0.0/8</code>, <code>172.16.0.0/12</code>, <code>192.168.0.0/16</code>). Public internet scanning is rejected.
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-5 gap-6">
                {/* Scan Configuration Form */}
                <div className="lg:col-span-2 bg-[#162032] border border-slate-800 rounded-xl p-6">
                  <h3 className="text-sm font-bold text-white mb-4 flex items-center">
                    <Terminal className="w-4 h-4 text-cyan-400 mr-2" /> Target Parameters
                  </h3>

                  <form onSubmit={handleStartScan} className="space-y-4">
                    <div>
                      <label className="text-xs font-semibold text-slate-300 block mb-1">Target Host / IP</label>
                      <input
                        type="text"
                        value={scanTarget}
                        onChange={e => setScanTarget(e.target.value)}
                        placeholder="127.0.0.1 or localhost"
                        className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm font-mono text-white focus:outline-none focus:border-cyan-500"
                        required
                      />
                      <span className="text-[10px] text-slate-500 font-mono mt-1 block">
                        Allowed: 127.0.0.1, localhost, 192.168.x.x, 10.x.x.x
                      </span>
                    </div>

                    <div>
                      <label className="text-xs font-semibold text-slate-300 block mb-1">Scan Profile</label>
                      <div className="space-y-2">
                        <label className="flex items-center p-2.5 bg-slate-900 rounded-lg border border-slate-800 cursor-pointer">
                          <input
                            type="radio"
                            name="profile"
                            value="quick"
                            checked={scanProfile === 'quick'}
                            onChange={() => setScanProfile('quick')}
                            className="mr-2 text-cyan-500"
                          />
                          <div>
                            <div className="text-xs font-bold text-white">Quick Scan (-F)</div>
                            <div className="text-[10px] text-slate-400">Scans top 100 most frequent ports rapidly</div>
                          </div>
                        </label>

                        <label className="flex items-center p-2.5 bg-slate-900 rounded-lg border border-slate-800 cursor-pointer">
                          <input
                            type="radio"
                            name="profile"
                            value="standard"
                            checked={scanProfile === 'standard'}
                            onChange={() => setScanProfile('standard')}
                            className="mr-2 text-cyan-500"
                          />
                          <div>
                            <div className="text-xs font-bold text-white">Standard Scan (-sV -F)</div>
                            <div className="text-[10px] text-slate-400">Port discovery + Service/version detection</div>
                          </div>
                        </label>

                        <label className="flex items-center p-2.5 bg-slate-900 rounded-lg border border-slate-800 cursor-pointer">
                          <input
                            type="radio"
                            name="profile"
                            value="custom"
                            checked={scanProfile === 'custom'}
                            onChange={() => setScanProfile('custom')}
                            className="mr-2 text-cyan-500"
                          />
                          <div>
                            <div className="text-xs font-bold text-white">Custom Port Range (-p)</div>
                            <div className="text-[10px] text-slate-400">User-selected bounded ports (e.g. 21-80, 443, 3000)</div>
                          </div>
                        </label>
                      </div>
                    </div>

                    {scanProfile === 'custom' && (
                      <div>
                        <label className="text-xs font-semibold text-slate-300 block mb-1">Custom Port Range</label>
                        <input
                          type="text"
                          value={customPorts}
                          onChange={e => setCustomPorts(e.target.value)}
                          placeholder="e.g. 21,22,80,443,3000 or 1-1024"
                          className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-cyan-500"
                        />
                      </div>
                    )}

                    {/* MANDATORY CHECKBOX */}
                    <div className="p-3 bg-rose-500/10 border border-rose-500/20 rounded-lg">
                      <label className="flex items-start space-x-2 text-xs text-rose-200 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={authConfirmed}
                          onChange={e => setAuthConfirmed(e.target.checked)}
                          className="mt-0.5 text-rose-500"
                        />
                        <span className="font-semibold">
                          "I confirm that I have authorization to scan this target."
                        </span>
                      </label>
                    </div>

                    {scanError && (
                      <div className="p-2.5 bg-rose-500/20 border border-rose-500/30 text-rose-300 text-xs rounded-lg">
                        {scanError}
                      </div>
                    )}

                    <button
                      type="submit"
                      disabled={isScanning}
                      className="w-full bg-cyan-500 hover:bg-cyan-400 disabled:bg-slate-700 text-slate-950 font-bold py-2.5 rounded-lg text-xs flex items-center justify-center space-x-2 transition-colors"
                    >
                      {isScanning ? (
                        <>
                          <div className="w-4 h-4 border-2 border-slate-950 border-t-transparent rounded-full animate-spin"></div>
                          <span>Probing Target Telemetry...</span>
                        </>
                      ) : (
                        <>
                          <Play className="w-4 h-4 fill-current" />
                          <span>Initiate Nmap Scan</span>
                        </>
                      )}
                    </button>
                  </form>
                </div>

                {/* Scan Results Panel */}
                <div className="lg:col-span-3 bg-[#162032] border border-slate-800 rounded-xl p-6 flex flex-col justify-between">
                  <div>
                    <div className="flex justify-between items-center mb-4">
                      <h3 className="text-sm font-bold text-white flex items-center">
                        <Layers className="w-4 h-4 text-cyan-400 mr-2" /> Port Scan Telemetry
                      </h3>
                      {latestScanResult ? (
                        <span className="text-[10px] font-mono text-emerald-400 bg-emerald-500/10 border border-emerald-500/30 px-2 py-0.5 rounded">
                          COMPLETED ({latestScanResult.duration}s)
                        </span>
                      ) : (
                        <span className="text-[10px] font-mono text-slate-500">Awaiting execution</span>
                      )}
                    </div>

                    {latestScanResult ? (
                      <div className="space-y-4">
                        {/* Meta info bar */}
                        <div className="p-3 bg-slate-900 rounded-lg border border-slate-800 grid grid-cols-4 gap-2 text-center text-xs font-mono">
                          <div>
                            <span className="text-slate-500 text-[10px] block">Target</span>
                            <span className="text-white font-bold">{latestScanResult.target}</span>
                          </div>
                          <div>
                            <span className="text-slate-500 text-[10px] block">Host Status</span>
                            <span className="text-emerald-400 font-bold">UP</span>
                          </div>
                          <div>
                            <span className="text-slate-500 text-[10px] block">Open Ports</span>
                            <span className="text-cyan-400 font-bold">{latestScanResult.open_port_count}</span>
                          </div>
                          <div>
                            <span className="text-slate-500 text-[10px] block">Duration</span>
                            <span className="text-slate-300 font-bold">{latestScanResult.duration}s</span>
                          </div>
                        </div>

                        {/* Ports Table */}
                        <div className="overflow-x-auto">
                          <table className="w-full text-left text-xs font-mono">
                            <thead>
                              <tr className="border-b border-slate-800 text-slate-400 text-[10px] uppercase">
                                <th className="pb-2">Port</th>
                                <th className="pb-2">Proto</th>
                                <th className="pb-2">State</th>
                                <th className="pb-2">Service</th>
                                <th className="pb-2">Product / Version</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-800/60">
                              {latestScanResult.ports?.map((p: any, i: number) => (
                                <tr key={i} className="hover:bg-slate-800/30">
                                  <td className="py-2 font-bold text-cyan-400">{p.port_number}</td>
                                  <td className="py-2 text-slate-400">{p.protocol}</td>
                                  <td className="py-2">
                                    <span
                                      className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                                        p.state === 'open'
                                          ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                                          : 'bg-rose-500/20 text-rose-400 border border-rose-500/30'
                                      }`}
                                    >
                                      {p.state.toUpperCase()}
                                    </span>
                                  </td>
                                  <td className="py-2 text-slate-200">{p.service_name}</td>
                                  <td className="py-2 text-slate-400 text-[11px]">
                                    {[p.product, p.version].filter(Boolean).join(' ') || 'Standard Daemon'}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    ) : (
                      <div className="text-center py-16 border border-dashed border-slate-800 rounded-xl text-slate-500 text-xs">
                        Configure authorized target parameters and initiate scan to display empirical Nmap findings.
                      </div>
                    )}
                  </div>

                  {latestScanResult && (
                    <div className="mt-4 pt-4 border-t border-slate-800 flex justify-between items-center text-xs">
                      <span className="text-slate-400">
                        Scan saved to SQLite audit record <strong>#{latestScanResult.scan_id}</strong>
                      </span>
                      <button
                        onClick={() => {
                          setSelectedReportScan(latestScanResult);
                          setCurrentTab('report-view');
                        }}
                        className="text-cyan-400 hover:text-cyan-300 font-semibold"
                      >
                        View Full Assessment Report &rarr;
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* TAB 5: HOST DISCOVERY */}
          {currentTab === 'host-discovery' && (
            <div className="max-w-5xl mx-auto space-y-6">
              <div className="bg-[#162032] border border-slate-800 rounded-xl p-6">
                <h2 className="text-base font-bold text-white mb-2 flex items-center">
                  <Radar className="w-5 h-5 text-cyan-400 mr-2" /> Network Host Discovery (Ping Sweep)
                </h2>
                <p className="text-xs text-slate-400 mb-4">
                  Sweeps authorized lab subnets using ICMP echo requests and ARP probes (Nmap <code>-sn</code>).
                </p>

                <form onSubmit={handleHostDiscovery} className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
                  <div className="md:col-span-1">
                    <label className="text-xs font-semibold text-slate-300 block mb-1">Target Subnet / CIDR</label>
                    <input
                      type="text"
                      value={discoveryTarget}
                      onChange={e => setDiscoveryTarget(e.target.value)}
                      placeholder="127.0.0.1 or 192.168.1.0/24"
                      className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-cyan-500"
                    />
                  </div>

                  <div className="md:col-span-1 flex items-center h-9">
                    <label className="flex items-center space-x-2 text-xs text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={discoveryAuth}
                        onChange={e => setDiscoveryAuth(e.target.checked)}
                        className="text-cyan-500"
                      />
                      <span>Confirm Authorization</span>
                    </label>
                  </div>

                  <div className="md:col-span-1">
                    <button
                      type="submit"
                      disabled={isDiscovering}
                      className="w-full bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold py-2 rounded-lg text-xs flex items-center justify-center space-x-1.5 transition-colors"
                    >
                      {isDiscovering ? (
                        <span>Sweeping Subnet...</span>
                      ) : (
                        <>
                          <Radar className="w-3.5 h-3.5" />
                          <span>Discover Active Hosts</span>
                        </>
                      )}
                    </button>
                  </div>
                </form>

                {discoveryError && (
                  <div className="mt-3 p-2 bg-rose-500/20 text-rose-300 text-xs rounded border border-rose-500/30">
                    {discoveryError}
                  </div>
                )}
              </div>

              {/* Host Results Table */}
              <div className="bg-[#162032] border border-slate-800 rounded-xl p-6">
                <div className="flex justify-between items-center mb-4">
                  <h3 className="text-sm font-bold text-white">Discovered Endpoints</h3>
                  <span className="text-xs font-mono text-cyan-400 bg-cyan-500/10 border border-cyan-500/30 px-2 py-0.5 rounded">
                    Total Hosts: {discoveryResult?.total_hosts || 0}
                  </span>
                </div>

                {discoveryResult?.hosts ? (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs font-mono">
                      <thead>
                        <tr className="border-b border-slate-800 text-slate-400 text-[10px] uppercase">
                          <th className="pb-2">IP Address</th>
                          <th className="pb-2">Hostname</th>
                          <th className="pb-2">Status</th>
                          <th className="pb-2">MAC Address</th>
                          <th className="pb-2">Device Vendor</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {discoveryResult.hosts.map((h: any, i: number) => (
                          <tr key={i} className="hover:bg-slate-800/30">
                            <td className="py-2.5 font-bold text-cyan-400">{h.ip_address}</td>
                            <td className="py-2.5 text-slate-200">{h.hostname}</td>
                            <td className="py-2.5">
                              <span className="bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 px-2 py-0.5 rounded text-[10px]">
                                {h.status.toUpperCase()}
                              </span>
                            </td>
                            <td className="py-2.5 text-slate-400">{h.mac_address || 'Loopback / Internal'}</td>
                            <td className="py-2.5 text-slate-300">{h.vendor || 'Virtual Interface'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="text-center py-10 border border-dashed border-slate-800 rounded-xl text-slate-500 text-xs">
                    Specify authorized subnet range to probe live hosts.
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 6: SERVICE ANALYSIS */}
          {currentTab === 'service-analysis' && (
            <div className="max-w-5xl mx-auto space-y-6">
              <div className="bg-[#162032] border border-slate-800 rounded-xl p-6">
                <div className="flex justify-between items-center mb-3">
                  <div>
                    <h2 className="text-base font-bold text-white flex items-center">
                      <Cpu className="w-5 h-5 text-cyan-400 mr-2" /> Service Detection & Analysis
                    </h2>
                    <p className="text-xs text-slate-400">
                      Rigorous differentiation between empirical observation, security consideration, and hardening recommendation.
                    </p>
                  </div>
                  <button
                    onClick={async () => {
                      setScanTarget('127.0.0.1');
                      setScanProfile('standard');
                      setAuthConfirmed(true);
                      setCurrentTab('network-scanner');
                    }}
                    className="bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-400 border border-cyan-500/30 px-3 py-1.5 rounded-lg text-xs font-semibold"
                  >
                    Scan Localhost Services
                  </button>
                </div>

                <div className="p-3 bg-slate-900 border border-slate-800 rounded-lg text-xs text-slate-300 mb-4">
                  <strong className="text-cyan-400">Important Cybersecurity Rule:</strong> An open port indicates a listening service, <em>not</em> an automatic vulnerability. For example, SSH on port 22 or HTTP on port 80 are standard services; the security evaluation depends on encryption status, patch posture, and access restrictions.
                </div>

                <div className="space-y-4">
                  {(latestScanResult?.services_analysis || [
                    {
                      port_number: 3000,
                      protocol: 'TCP',
                      state: 'open',
                      service_name: 'http-node',
                      title: 'Node.js Web Server',
                      observation: 'TCP port 3000 is open and NetSecureX Dev Server is listening.',
                      security_concern: 'Development server bound to network interface. Ensure debug endpoints are restricted.',
                      recommendation: 'Bind development servers strictly to 127.0.0.1 and employ reverse proxies in production.'
                    },
                    {
                      port_number: 22,
                      protocol: 'TCP',
                      state: 'open',
                      service_name: 'ssh',
                      title: 'OpenSSH Remote Shell',
                      observation: 'TCP port 22 is open and SSH service was detected.',
                      security_concern: 'SSH is standard for secure administration, but exposed daemons are targets for brute-force attacks.',
                      recommendation: 'Restrict access with ACLs, use public-key authentication, and disable root login.'
                    },
                    {
                      port_number: 80,
                      protocol: 'TCP',
                      state: 'open',
                      service_name: 'http',
                      title: 'Hypertext Transfer Protocol',
                      observation: 'TCP port 80 is open and HTTP web server was detected.',
                      security_concern: 'HTTP transmits traffic unencrypted across the network.',
                      recommendation: 'Review whether HTTPS is available and configure automatic HTTP-to-HTTPS redirection.'
                    }
                  ]).map((svc: any, idx: number) => (
                    <div key={idx} className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-2">
                      <div className="flex justify-between items-center">
                        <span className="font-mono text-cyan-400 font-bold text-xs">
                          PORT {svc.port_number}/{svc.protocol} &bull; {svc.service_name?.toUpperCase()}
                        </span>
                        <span className="text-[10px] bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 px-2 py-0.5 rounded font-mono">
                          {svc.state?.toUpperCase()}
                        </span>
                      </div>

                      <div className="text-xs text-white font-semibold">{svc.title}</div>

                      <div className="grid grid-cols-1 md:grid-cols-3 gap-2 text-xs pt-1">
                        <div className="bg-slate-900 p-2.5 rounded border border-slate-800">
                          <span className="text-[10px] text-slate-500 block uppercase font-mono">Empirical Observation</span>
                          <span className="text-slate-300">{svc.observation}</span>
                        </div>

                        <div className="bg-slate-900 p-2.5 rounded border border-slate-800">
                          <span className="text-[10px] text-amber-500 block uppercase font-mono">Security Consideration</span>
                          <span className="text-slate-300">{svc.security_concern}</span>
                        </div>

                        <div className="bg-slate-900 p-2.5 rounded border border-slate-800">
                          <span className="text-[10px] text-emerald-400 block uppercase font-mono">Hardening Action</span>
                          <span className="text-emerald-300">{svc.recommendation}</span>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* TAB 7: SECURITY ASSESSMENT RULE ENGINE */}
          {currentTab === 'security-assessment' && (
            <div className="max-w-5xl mx-auto space-y-6">
              <div className="bg-[#162032] border border-slate-800 rounded-xl p-6">
                <div className="flex justify-between items-center mb-3">
                  <div>
                    <h2 className="text-base font-bold text-white flex items-center">
                      <ShieldCheck className="w-5 h-5 text-cyan-400 mr-2" /> Rule-Based Security Assessment Engine
                    </h2>
                    <p className="text-xs text-slate-400">
                      Evaluates network telemetry against deterministic cybersecurity rules (Asset &rarr; Threat &rarr; Concern &rarr; Impact &rarr; Risk &rarr; Remediation).
                    </p>
                  </div>
                </div>

                <div className="p-3 bg-slate-900 border border-slate-800 rounded-lg text-xs text-slate-400 mb-4">
                  <strong className="text-cyan-400">Educational Assessment Disclaimer:</strong> Risk classification is a basic rule-based assessment for educational purposes. It does not fabricate CVSS scores or unverified CVE exploit claims.
                </div>

                <div className="space-y-4">
                  {(latestScanResult?.assessment?.findings || [
                    {
                      finding_id: 'NSX-001',
                      title: 'HTTP Service Detected',
                      asset: 'Network Service (Port 80/TCP)',
                      evidence: 'TCP/80 is open.',
                      security_concern: 'HTTP transmits traffic in cleartext between clients and server.',
                      potential_impact: 'Observation shows plaintext web service. Not automatically a confirmed vulnerability.',
                      risk_level: 'INFORMATIONAL',
                      recommendation: 'Review whether HTTPS is available and appropriately configured.',
                      related_port: 80,
                      related_service: 'http'
                    },
                    {
                      finding_id: 'NSX-002',
                      title: 'SSH Service Detected',
                      asset: 'Network Service (Port 22/TCP)',
                      evidence: 'TCP/22 is open.',
                      security_concern: 'Administrative service exposed on the network boundary.',
                      potential_impact: 'Brute-force risk or unauthorized access if weak passwords or unpatched software are present.',
                      risk_level: 'INFORMATIONAL',
                      recommendation: 'Restrict access, use strong authentication, and keep the service updated.',
                      related_port: 22,
                      related_service: 'ssh'
                    }
                  ]).map((f: any, idx: number) => (
                    <div
                      key={idx}
                      className={`bg-slate-900/80 border rounded-xl p-5 space-y-3 ${
                        f.risk_level === 'HIGH'
                          ? 'border-l-4 border-l-rose-500 border-slate-800'
                          : f.risk_level === 'MEDIUM'
                          ? 'border-l-4 border-l-amber-500 border-slate-800'
                          : 'border-l-4 border-l-cyan-500 border-slate-800'
                      }`}
                    >
                      <div className="flex justify-between items-center">
                        <span className="font-mono text-cyan-400 font-bold text-xs">{f.finding_id}: {f.title}</span>
                        <span
                          className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded ${
                            f.risk_level === 'HIGH'
                              ? 'bg-rose-500/20 text-rose-400 border border-rose-500/30'
                              : f.risk_level === 'MEDIUM'
                              ? 'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                              : 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30'
                          }`}
                        >
                          {f.risk_level}
                        </span>
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                        <div>
                          <span className="text-slate-500 text-[10px] uppercase font-mono block">Asset</span>
                          <span className="text-slate-200">{f.asset}</span>
                        </div>
                        <div>
                          <span className="text-slate-500 text-[10px] uppercase font-mono block">Evidence</span>
                          <code className="text-cyan-300 font-mono text-[11px]">{f.evidence}</code>
                        </div>
                      </div>

                      <div className="text-xs space-y-1">
                        <div>
                          <strong className="text-amber-400">Security Concern:</strong>{' '}
                          <span className="text-slate-300">{f.security_concern}</span>
                        </div>
                        <div>
                          <strong className="text-rose-400">Potential Impact:</strong>{' '}
                          <span className="text-slate-300">{f.potential_impact}</span>
                        </div>
                      </div>

                      <div className="p-3 bg-emerald-500/10 border border-emerald-500/20 rounded-lg text-xs text-emerald-300 flex items-start space-x-2">
                        <ShieldCheck className="w-4 h-4 flex-shrink-0 text-emerald-400 mt-0.5" />
                        <div>
                          <strong className="text-white">Recommendation:</strong> {f.recommendation}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* TAB 8: SCAN HISTORY */}
          {currentTab === 'history' && (
            <div className="max-w-6xl mx-auto space-y-6">
              <div className="bg-[#162032] border border-slate-800 rounded-xl p-6">
                <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-3 mb-4">
                  <div>
                    <h2 className="text-base font-bold text-white flex items-center">
                      <Clock className="w-5 h-5 text-cyan-400 mr-2" /> SQLite Audit History
                    </h2>
                    <p className="text-xs text-slate-400">Persisted scan logs and risk metrics</p>
                  </div>

                  <div className="flex items-center space-x-2 w-full sm:w-auto">
                    <input
                      type="text"
                      value={historySearch}
                      onChange={e => setHistorySearch(e.target.value)}
                      placeholder="Filter target or ID..."
                      className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-xs font-mono text-white focus:outline-none"
                    />
                    <select
                      value={historyRiskFilter}
                      onChange={e => setHistoryRiskFilter(e.target.value)}
                      className="bg-slate-900 border border-slate-700 rounded-lg px-2 py-1.5 text-xs text-slate-300 focus:outline-none"
                    >
                      <option value="all">All Risks</option>
                      <option value="high">High Risk Only</option>
                      <option value="medium">Medium Risk</option>
                    </select>
                  </div>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs font-mono">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400 text-[10px] uppercase">
                        <th className="pb-2.5">ID</th>
                        <th className="pb-2.5">Target</th>
                        <th className="pb-2.5">Profile</th>
                        <th className="pb-2.5">Date</th>
                        <th className="pb-2.5">Duration</th>
                        <th className="pb-2.5">Open Ports</th>
                        <th className="pb-2.5">Risk Findings</th>
                        <th className="pb-2.5 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {allScans
                        .filter(s => {
                          const matchesQuery = !historySearch || s.target.includes(historySearch) || s.id.toString().includes(historySearch);
                          const matchesRisk =
                            historyRiskFilter === 'all' ||
                            (historyRiskFilter === 'high' && s.high_risk_count > 0) ||
                            (historyRiskFilter === 'medium' && s.medium_risk_count > 0);
                          return matchesQuery && matchesRisk;
                        })
                        .map(s => (
                          <tr key={s.id} className="hover:bg-slate-800/30">
                            <td className="py-3 text-cyan-400 font-bold">#{s.id}</td>
                            <td className="py-3 text-white">{s.target}</td>
                            <td className="py-3 uppercase text-[10px] text-slate-400">{s.scan_type}</td>
                            <td className="py-3 text-slate-400 text-[11px]">{s.scan_date}</td>
                            <td className="py-3 text-slate-300">{s.duration}s</td>
                            <td className="py-3">
                              <span className="bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 px-2 py-0.5 rounded text-[10px]">
                                {s.open_port_count} OPEN
                              </span>
                            </td>
                            <td className="py-3">
                              <div className="flex space-x-1">
                                {s.high_risk_count > 0 && (
                                  <span className="bg-rose-500 text-white px-1.5 py-0.5 rounded text-[10px]">
                                    H:{s.high_risk_count}
                                  </span>
                                )}
                                {s.medium_risk_count > 0 && (
                                  <span className="bg-amber-500 text-slate-950 px-1.5 py-0.5 rounded text-[10px]">
                                    M:{s.medium_risk_count}
                                  </span>
                                )}
                                {s.high_risk_count === 0 && s.medium_risk_count === 0 && (
                                  <span className="bg-emerald-500/20 text-emerald-400 px-1.5 py-0.5 rounded text-[10px]">
                                    SECURE
                                  </span>
                                )}
                              </div>
                            </td>
                            <td className="py-3 text-right space-x-2">
                              <button
                                onClick={() => {
                                  setSelectedReportScan(s);
                                  setCurrentTab('report-view');
                                }}
                                className="text-cyan-400 hover:text-cyan-300 font-sans text-xs underline"
                              >
                                View Report
                              </button>
                              <button
                                onClick={() => handleDeleteScan(s.id)}
                                className="text-rose-400 hover:text-rose-300 text-xs"
                                title="Delete Scan"
                              >
                                <Trash2 className="w-3.5 h-3.5 inline" />
                              </button>
                            </td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* TAB 9: IN-APP ASSESSMENT REPORT */}
          {currentTab === 'report-view' && (
            <div className="max-w-4xl mx-auto space-y-6">
              <div className="flex justify-between items-center no-print">
                <button
                  onClick={() => setCurrentTab('history')}
                  className="text-xs text-slate-400 hover:text-slate-200"
                >
                  &larr; Back to History
                </button>
                <button
                  onClick={() => window.print()}
                  className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold px-3 py-1.5 rounded-lg text-xs flex items-center space-x-1.5"
                >
                  <Printer className="w-3.5 h-3.5" />
                  <span>Print / Save as PDF</span>
                </button>
              </div>

              {/* Printable Document Box */}
              <div className="bg-[#162032] border border-slate-800 rounded-xl p-8 space-y-6 print:border-none print:p-0 print:bg-white print:text-black">
                {/* Header */}
                <div className="border-b border-slate-800 pb-4 flex justify-between items-start">
                  <div>
                    <div className="flex items-center space-x-2">
                      <Shield className="w-6 h-6 text-cyan-400" />
                      <h1 className="text-xl font-bold text-white">NetSecureX Security Assessment Report</h1>
                    </div>
                    <div className="text-xs font-mono text-slate-400 mt-1">
                      Document Ref: NSX-RPT-00{selectedReportScan?.id || 1} &bull; Auditor: {username}
                    </div>
                  </div>
                  <div className="text-right">
                    <span className="text-[10px] font-mono bg-rose-500/10 text-rose-400 border border-rose-500/30 px-2 py-0.5 rounded font-bold uppercase">
                      Authorized Lab Scope
                    </span>
                    <div className="text-xs text-slate-400 font-mono mt-1">
                      {selectedReportScan?.scan_date || new Date().toISOString()}
                    </div>
                  </div>
                </div>

                {/* Section 1: Executive Summary */}
                <div>
                  <h2 className="text-xs font-mono uppercase tracking-wider text-cyan-400 font-bold mb-2">
                    1. Executive Summary & Scope
                  </h2>
                  <div className="p-3 bg-slate-900 rounded-lg border border-slate-800 grid grid-cols-3 gap-2 text-xs font-mono">
                    <div>
                      <span className="text-slate-500 block text-[10px]">Target Host</span>
                      <span className="text-white font-bold">{selectedReportScan?.target || '127.0.0.1'}</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px]">Scan Profile</span>
                      <span className="text-slate-200 uppercase">{selectedReportScan?.scan_type || 'quick'}</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px]">Risk Classification</span>
                      <span className="text-emerald-400 font-bold">
                        {selectedReportScan?.high_risk_count > 0
                          ? 'ELEVATED RISK'
                          : selectedReportScan?.medium_risk_count > 0
                          ? 'MODERATE RISK'
                          : 'SATISFACTORY'}
                      </span>
                    </div>
                  </div>
                </div>

                {/* Section 2: Methodology */}
                <div>
                  <h2 className="text-xs font-mono uppercase tracking-wider text-cyan-400 font-bold mb-2">
                    2. Assessment Methodology
                  </h2>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    The audit was conducted via automated network socket reconnaissance using the Nmap security engine, followed by deterministic rule-based threat evaluation. Scopes are strictly restricted to authorized RFC 1918 private IPv4 subnets and localhost boundaries.
                  </p>
                </div>

                {/* Section 3: Open Ports & Services */}
                <div>
                  <h2 className="text-xs font-mono uppercase tracking-wider text-cyan-400 font-bold mb-2">
                    3. Network Ports & Services
                  </h2>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs font-mono">
                      <thead>
                        <tr className="border-b border-slate-800 text-slate-400 text-[10px] uppercase">
                          <th className="pb-1.5">Port/Proto</th>
                          <th className="pb-1.5">State</th>
                          <th className="pb-1.5">Service</th>
                          <th className="pb-1.5">Version Details</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {(selectedReportScan?.ports || [
                          { port_number: 3000, protocol: 'TCP', state: 'open', service_name: 'http-node', product: 'Express Web Server' }
                        ]).map((p: any, i: number) => (
                          <tr key={i}>
                            <td className="py-2 text-cyan-400 font-bold">{p.port_number}/{p.protocol}</td>
                            <td className="py-2 text-emerald-400">{p.state.toUpperCase()}</td>
                            <td className="py-2 text-slate-200">{p.service_name}</td>
                            <td className="py-2 text-slate-400">{p.product || 'Standard Daemon'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* Section 4: Security Findings */}
                <div>
                  <h2 className="text-xs font-mono uppercase tracking-wider text-cyan-400 font-bold mb-2">
                    4. Security Assessment Findings
                  </h2>
                  <div className="space-y-3">
                    {(selectedReportScan?.findings || [
                      {
                        finding_id: 'NSX-001',
                        title: 'HTTP Service Detected',
                        asset: 'Network Service',
                        evidence: 'TCP/3000 is open.',
                        security_concern: 'HTTP transmits traffic in cleartext.',
                        risk_level: 'INFORMATIONAL',
                        recommendation: 'Review whether HTTPS is required.'
                      }
                    ]).map((f: any, i: number) => (
                      <div key={i} className="p-3 bg-slate-900 rounded-lg border border-slate-800 text-xs space-y-1">
                        <div className="flex justify-between items-center">
                          <span className="font-mono text-cyan-400 font-bold">{f.finding_id}: {f.title}</span>
                          <span className="font-mono text-[10px] font-bold text-slate-300">{f.risk_level}</span>
                        </div>
                        <div className="text-slate-300"><strong>Concern:</strong> {f.security_concern}</div>
                        <div className="text-emerald-300"><strong>Recommendation:</strong> {f.recommendation}</div>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Section 5: Conclusion */}
                <div className="border-t border-slate-800 pt-4 text-xs text-slate-400">
                  <h2 className="text-xs font-mono uppercase tracking-wider text-cyan-400 font-bold mb-1">
                    5. Conclusion & Recommendations
                  </h2>
                  <p>
                    Periodic network audits and baseline port discovery should be scheduled regularly. Ensure the Principle of Least Privilege is applied to close any unnecessary listening services.
                  </p>
                  <div className="flex justify-between items-center text-[10px] font-mono text-slate-500 mt-4 pt-2 border-t border-slate-800">
                    <span>Generated by NetSecureX Cybersecurity Toolkit</span>
                    <span>Verified B.Tech Student Audit</span>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* TAB 10: PYTHON ARCHITECTURE & AUTOMATED TEST RUNNER */}
          {currentTab === 'python-tests' && (
            <div className="max-w-5xl mx-auto space-y-6">
              <div className="bg-[#162032] border border-slate-800 rounded-xl p-6">
                <div className="flex justify-between items-center mb-3">
                  <div>
                    <h2 className="text-base font-bold text-white flex items-center">
                      <Code2 className="w-5 h-5 text-cyan-400 mr-2" /> Python Flask Architecture & Automated Test Runner
                    </h2>
                    <p className="text-xs text-slate-400">
                      Execute the full Python unit test suite (23 automated test cases) directly on the local environment.
                    </p>
                  </div>
                  <button
                    onClick={handleRunPythonTests}
                    disabled={isRunningPythonTests}
                    className="bg-cyan-500 hover:bg-cyan-400 disabled:bg-slate-700 text-slate-950 font-bold px-4 py-2 rounded-lg text-xs flex items-center space-x-1.5 transition-colors"
                  >
                    {isRunningPythonTests ? (
                      <>
                        <div className="w-3.5 h-3.5 border-2 border-slate-950 border-t-transparent rounded-full animate-spin"></div>
                        <span>Executing Tests...</span>
                      </>
                    ) : (
                      <>
                        <Play className="w-3.5 h-3.5 fill-current" />
                        <span>Run All Python Tests</span>
                      </>
                    )}
                  </button>
                </div>

                {/* Terminal Console Output */}
                <div className="mt-4 bg-[#070b12] border border-slate-800 rounded-xl p-4 font-mono text-xs text-cyan-300">
                  <div className="flex justify-between items-center pb-2 mb-2 border-b border-slate-800 text-[10px] text-slate-500">
                    <span>bash: python3 -m unittest discover -s netsecurex/tests -p "test_*.py"</span>
                    <span>Status: {isRunningPythonTests ? 'Running' : pythonTestOutput ? 'Finished' : 'Idle'}</span>
                  </div>
                  <pre className="whitespace-pre-wrap leading-relaxed">
                    {pythonTestOutput ||
                      'Click "Run All Python Tests" to execute all 23 unit test cases across password_analyzer, hash_generator, target_validation, and vulnerability_rules.\n\nAll Python source files are located in /netsecurex/ and ready for local execution with "python app.py".'}
                  </pre>
                </div>

                {/* Architecture Overview */}
                <div className="mt-6 pt-4 border-t border-slate-800">
                  <h3 className="text-sm font-bold text-white mb-2">Flask Backend Structure</h3>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono">
                    <div className="bg-slate-900 p-3 rounded-lg border border-slate-800">
                      <div className="text-cyan-400 font-bold mb-1">/scanner/</div>
                      <div className="text-slate-400 text-[11px]">
                        &bull; nmap_scanner.py<br />
                        &bull; host_discovery.py<br />
                        &bull; port_scanner.py<br />
                        &bull; service_detector.py
                      </div>
                    </div>

                    <div className="bg-slate-900 p-3 rounded-lg border border-slate-800">
                      <div className="text-cyan-400 font-bold mb-1">/security/</div>
                      <div className="text-slate-400 text-[11px]">
                        &bull; password_analyzer.py<br />
                        &bull; hash_generator.py<br />
                        &bull; vulnerability_rules.py<br />
                        &bull; risk_assessment.py
                      </div>
                    </div>

                    <div className="bg-slate-900 p-3 rounded-lg border border-slate-800">
                      <div className="text-cyan-400 font-bold mb-1">/database/ & /tests/</div>
                      <div className="text-slate-400 text-[11px]">
                        &bull; models.py (SQLite DAO)<br />
                        &bull; database.py (Init & Seed)<br />
                        &bull; test_password.py<br />
                        &bull; test_risk.py (23 Tests)
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* TAB 11: ABOUT & ETHICS */}
          {currentTab === 'about' && (
            <div className="max-w-4xl mx-auto space-y-6">
              <div className="bg-[#162032] border border-slate-800 rounded-xl p-8 space-y-6">
                <div className="flex items-center space-x-3 pb-4 border-b border-slate-800">
                  <Shield className="w-8 h-8 text-cyan-400" />
                  <div>
                    <h2 className="text-xl font-bold text-white">NetSecureX</h2>
                    <div className="text-xs text-slate-400 font-mono">
                      "Analyze. Assess. Secure." &bull; B.Tech CSE Cybersecurity Project
                    </div>
                  </div>
                </div>

                <div className="p-4 bg-rose-500/10 border border-rose-500/20 rounded-xl text-rose-300 text-xs space-y-1">
                  <strong className="text-rose-200 font-bold flex items-center">
                    <ShieldAlert className="w-4 h-4 mr-1.5" /> Legal & Ethical Security Notice
                  </strong>
                  <p>
                    NetSecureX is engineered solely for authorized academic audits, private CTF lab simulations, and defensive hardening. Unauthorized scanning against public internet IP addresses or systems without written permission is strictly prohibited and illegal under the CFAA and international cyber laws.
                  </p>
                </div>

                <div>
                  <h3 className="text-sm font-bold text-white mb-2">Project Philosophy & Core Pillars</h3>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                    <div className="p-3 bg-slate-900 rounded-lg border border-slate-800">
                      <div className="font-bold text-cyan-400 mb-1">1. Zero-Retention Memory Privacy</div>
                      <p className="text-slate-400">
                        Passwords evaluated in the Password Strength Analyzer exist strictly in transient RAM during analysis. They are never written to disk, logged, or stored in SQLite.
                      </p>
                    </div>

                    <div className="p-3 bg-slate-900 rounded-lg border border-slate-800">
                      <div className="font-bold text-cyan-400 mb-1">2. Safe Subprocess Execution</div>
                      <p className="text-slate-400">
                        Nmap executions utilize sanitized argument arrays (`[binary, ...args]`), eliminating shell injection vectors (`shell=True` is prohibited).
                      </p>
                    </div>

                    <div className="p-3 bg-slate-900 rounded-lg border border-slate-800">
                      <div className="font-bold text-cyan-400 mb-1">3. Transparent Rule-Based Risk</div>
                      <p className="text-slate-400">
                        Risk levels (High, Medium, Low, Informational) follow deterministic rules without fabricating artificial CVSS scores or unverified CVE claims.
                      </p>
                    </div>

                    <div className="p-3 bg-slate-900 rounded-lg border border-slate-800">
                      <div className="font-bold text-cyan-400 mb-1">4. Principle of Least Privilege</div>
                      <p className="text-slate-400">
                        Recommendations guide system administrators to shut down unnecessary listening services, restrict admin access, and enforce transport layer encryption.
                      </p>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
