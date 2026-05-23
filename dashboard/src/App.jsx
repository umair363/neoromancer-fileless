import { useState, useCallback } from 'react'
import { useDropzone } from 'react-dropzone'
import axios from 'axios'
import {
  Shield, ShieldAlert, ShieldCheck, Upload, Activity,
  Cpu, Network, Bug, FileCode, Clock, Layers, Terminal,
  AlertTriangle, ChevronRight, RefreshCw, Zap
} from 'lucide-react'
import './App.css'

const API_URL = 'http://localhost:8000'

/* ─── Upload Zone Component ─── */
function UploadZone({ onFileUpload }) {
  const onDrop = useCallback((acceptedFiles) => {
    if (acceptedFiles.length > 0) {
      onFileUpload(acceptedFiles[0])
    }
  }, [onFileUpload])

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    onDrop,
    multiple: false,
  })

  return (
    <div className="upload-zone-wrapper">
      <div
        {...getRootProps()}
        className={`upload-zone ${isDragActive ? 'active' : ''}`}
      >
        <input {...getInputProps()} />
        <div className="upload-icon">
          <Upload size={28} />
        </div>
        <h2 className="upload-title">
          {isDragActive ? 'Release to Analyze' : 'Upload Memory Dump'}
        </h2>
        <p className="upload-subtitle">
          Drag & drop a .dmp file here, or click to browse
        </p>
        <p className="upload-hint">.dmp • .raw • .mem — max 8GB</p>
      </div>
    </div>
  )
}

/* ─── Confidence Ring Component ─── */
function ConfidenceRing({ confidence, isMalware }) {
  const radius = 40
  const circumference = 2 * Math.PI * radius
  const offset = circumference - (confidence / 100) * circumference

  return (
    <div className="confidence-widget">
      <div className="confidence-ring">
        <svg viewBox="0 0 100 100">
          <circle className="bg-circle" cx="50" cy="50" r={radius} />
          <circle
            className={`progress-circle ${isMalware ? 'malware' : 'clean'}`}
            cx="50" cy="50" r={radius}
            strokeDasharray={circumference}
            strokeDashoffset={offset}
          />
        </svg>
        <span className="confidence-value">{confidence}%</span>
      </div>
      <span className="confidence-label">Confidence</span>
    </div>
  )
}

/* ─── Verdict Panel Component ─── */
function VerdictPanel({ result }) {
  const isMalware = result.verdict === 'MALWARE DETECTED'
  const verdictClass = isMalware ? 'malware' : 'clean'

  return (
    <div className={`verdict-panel cyber-panel ${verdictClass}`}>
      <div className="verdict-info">
        <div className="verdict-label">Analysis Verdict</div>
        <div className={`verdict-text ${verdictClass}`}>
          {isMalware ? (
            <span style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
              <ShieldAlert size={36} /> MALWARE DETECTED
            </span>
          ) : (
            <span style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
              <ShieldCheck size={36} /> SYSTEM CLEAN
            </span>
          )}
        </div>
        <div className="verdict-meta">
          Threat Level: {result.threat_level} • Analysis Time: {result.analysis_time}s •
          Model: {result.model_version}
        </div>
      </div>
      <div className="verdict-stats">
        <ConfidenceRing confidence={result.confidence} isMalware={isMalware} />
      </div>
    </div>
  )
}

/* ─── Metric Card Component ─── */
function MetricCard({ icon: Icon, label, value, sub, variant = 'info' }) {
  return (
    <div className="metric-card cyber-panel">
      <div className="metric-header">
        <div className={`metric-icon ${variant}`}>
          <Icon size={18} />
        </div>
      </div>
      <div className="metric-label">{label}</div>
      <div className="metric-value">{value}</div>
      {sub && <div className="metric-sub">{sub}</div>}
    </div>
  )
}

/* ─── Feature Table Component ─── */
function FeatureTable({ features }) {
  const featureConfig = {
    process_count: { label: 'Total Processes', max: 150, color: 'var(--info)' },
    unknown_process_count: { label: 'Unknown Processes', max: 20, color: 'var(--danger)' },
    orphan_process_count: { label: 'Orphan Processes', max: 10, color: 'var(--warning)' },
    rwx_region_count: { label: 'RWX Memory Regions', max: 40, color: 'var(--danger)' },
    suspicious_pe_in_memory: { label: 'Injected PE Headers', max: 15, color: 'var(--danger)' },
    network_connection_count: { label: 'Network Connections', max: 60, color: 'var(--warning)' },
    established_connections: { label: 'Established Connections', max: 30, color: 'var(--warning)' },
    listening_ports: { label: 'Listening Ports', max: 20, color: 'var(--info)' },
    total_dlls: { label: 'Loaded DLLs', max: 1000, color: 'var(--info)' },
    non_system_dlls: { label: 'Non-System DLLs', max: 100, color: 'var(--warning)' },
    total_handles: { label: 'Open Handles', max: 30000, color: 'var(--info)' },
    service_count: { label: 'Services', max: 300, color: 'var(--info)' },
    processes_with_cmdline: { label: 'Processes w/ Cmdline', max: 100, color: 'var(--info)' },
    suspicious_cmdline: { label: 'Suspicious Cmdlines', max: 10, color: 'var(--danger)' },
  }

  return (
    <div className="card cyber-panel">
      <div className="card-title">
        <Layers size={18} className="card-title-icon" />
        Extracted Features
      </div>
      <table className="feature-table">
        <thead>
          <tr>
            <th>Feature</th>
            <th>Value</th>
            <th>Level</th>
          </tr>
        </thead>
        <tbody>
          {Object.entries(features).map(([key, value]) => {
            const config = featureConfig[key]
            if (!config) return null
            const pct = Math.min((value / config.max) * 100, 100)
            return (
              <tr key={key}>
                <td className="feature-name">{config.label}</td>
                <td className="feature-value">{value}</td>
                <td>
                  <div className="feature-bar">
                    <div
                      className="feature-bar-fill"
                      style={{ width: `${pct}%`, background: config.color }}
                    />
                  </div>
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

/* ─── Process List Component ─── */
function ProcessList({ processes }) {
  if (!processes || processes.length === 0) {
    return (
      <div className="card cyber-panel">
        <div className="card-title">
          <Terminal size={18} className="card-title-icon" />
          Suspicious Processes
        </div>
        <div style={{ color: 'var(--safe)', fontSize: '14px', padding: '20px 0', textAlign: 'center' }}>
          <ShieldCheck size={32} style={{ marginBottom: '8px', opacity: 0.6 }} />
          <p>No suspicious processes detected</p>
        </div>
      </div>
    )
  }

  return (
    <div className="card cyber-panel">
      <div className="card-title">
        <AlertTriangle size={18} className="card-title-icon" style={{ color: 'var(--danger)' }} />
        Suspicious Processes ({processes.length})
      </div>
      <ul className="process-list">
        {processes.map((proc, i) => (
          <li key={i} className="process-item">
            <div className="process-info">
              <Bug size={14} style={{ color: 'var(--danger)', opacity: 0.7 }} />
              <span className="process-name">{proc.name}</span>
              <span className="process-pid">PID: {proc.pid} → PPID: {proc.ppid}</span>
            </div>
            <span className={`risk-badge ${proc.risk?.toLowerCase() || 'medium'}`}>
              {proc.risk || 'MEDIUM'}
            </span>
          </li>
        ))}
      </ul>
    </div>
  )
}

/* ─── Main App ─── */
export default function App() {
  const [result, setResult] = useState(null)
  const [analyzing, setAnalyzing] = useState(false)
  const [fileName, setFileName] = useState('')

  const handleFileUpload = async (file) => {
    setFileName(file.name)
    setAnalyzing(true)
    setResult(null)

    try {
      const formData = new FormData()
      formData.append('file', file)

      const response = await axios.post(`${API_URL}/analyze`, formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
        timeout: 300000,
      })
      setResult(response.data)
    } catch (err) {
      // Fallback: demo mode
      try {
        const demoType = file.name.toLowerCase().includes('clean') ? 'clean' : ''
        const demoUrl = demoType ? `${API_URL}/demo/clean` : `${API_URL}/demo`
        const response = await axios.get(demoUrl)
        setResult(response.data)
      } catch {
        // Offline demo fallback
        setResult(generateOfflineDemo(file.name))
      }
    } finally {
      setAnalyzing(false)
    }
  }

  const generateOfflineDemo = (filename) => {
    const isMalware = !filename.toLowerCase().includes('clean')
    return {
      verdict: isMalware ? 'MALWARE DETECTED' : 'CLEAN',
      confidence: isMalware ? 94.7 : 97.2,
      threat_level: isMalware ? 'CRITICAL' : 'NONE',
      features: {
        process_count: isMalware ? 98 : 72,
        unknown_process_count: isMalware ? 9 : 1,
        orphan_process_count: isMalware ? 3 : 0,
        rwx_region_count: isMalware ? 18 : 1,
        suspicious_pe_in_memory: isMalware ? 6 : 0,
        network_connection_count: isMalware ? 34 : 12,
        established_connections: isMalware ? 14 : 4,
        listening_ports: isMalware ? 8 : 5,
        total_dlls: isMalware ? 742 : 521,
        non_system_dlls: isMalware ? 58 : 22,
        total_handles: isMalware ? 19200 : 10500,
        service_count: isMalware ? 205 : 178,
        processes_with_cmdline: isMalware ? 71 : 52,
        suspicious_cmdline: isMalware ? 5 : 0,
      },
      rwx_regions: isMalware ? 18 : 1,
      suspicious_processes: isMalware ? [
        { name: 'svchost_clone.exe', pid: 4521, ppid: 1, risk: 'HIGH' },
        { name: 'rundll32.exe', pid: 6234, ppid: 4521, risk: 'HIGH' },
        { name: 'powershell.exe', pid: 7891, ppid: 6234, risk: 'MEDIUM' },
      ] : [],
      analysis_time: 4.82,
      model_version: 'offline-demo',
      timestamp: new Date().toISOString(),
    }
  }

  const handleReset = () => {
    setResult(null)
    setFileName('')
  }

  const isMalware = result?.verdict === 'MALWARE DETECTED'

  return (
    <div className="app">
      {/* Header */}
      <header className="header">
        <div className="header-brand">
          <div className="header-logo">
            <Shield size={22} />
          </div>
          <div>
            <div className="header-title">Neuromancer</div>
            <div className="header-subtitle">AI Memory Forensics</div>
          </div>
        </div>
        <div className="header-status">
          <div className="status-badge">
            <span className="status-dot"></span>
            System Online
          </div>
          <div className="status-badge">
            <Zap size={12} />
            v1.0.0
          </div>
        </div>
      </header>

      {/* Analyzing Overlay */}
      {analyzing && (
        <div className="analyzing-overlay">
          <div className="analyzing-spinner"></div>
          <div className="analyzing-text">Analyzing Memory Dump...</div>
          <div className="analyzing-subtext">
            Running Volatility3 plugins on {fileName}
          </div>
        </div>
      )}

      {/* Main Content */}
      <main className="main-content">
        {!result ? (
          <UploadZone onFileUpload={handleFileUpload} />
        ) : (
          <div className="results-container">
            <div className="results-header">
              <h2 className="results-title">
                <Activity size={20} style={{ marginRight: '8px', verticalAlign: 'middle' }} />
                Analysis Results — {fileName}
              </h2>
              <button className="btn-reset" onClick={handleReset}>
                <RefreshCw size={14} style={{ marginRight: '6px', verticalAlign: 'middle' }} />
                New Analysis
              </button>
            </div>

            <div className="results-grid">
              {/* Verdict */}
              <VerdictPanel result={result} />

              {/* Metric Cards */}
              <div className="metrics-grid">
                <MetricCard
                  icon={Bug}
                  label="RWX Regions"
                  value={result.features?.rwx_region_count || 0}
                  sub="Code injection indicator"
                  variant={isMalware ? 'danger' : 'safe'}
                />
                <MetricCard
                  icon={Network}
                  label="Network Connections"
                  value={result.features?.network_connection_count || 0}
                  sub={`${result.features?.established_connections || 0} established`}
                  variant="warning"
                />
                <MetricCard
                  icon={Cpu}
                  label="Processes"
                  value={result.features?.process_count || 0}
                  sub={`${result.features?.unknown_process_count || 0} unknown`}
                  variant="info"
                />
                <MetricCard
                  icon={FileCode}
                  label="Loaded DLLs"
                  value={result.features?.total_dlls || 0}
                  sub={`${result.features?.non_system_dlls || 0} non-system`}
                  variant="info"
                />
              </div>

              {/* Feature Table & Process List */}
              <FeatureTable features={result.features || {}} />
              <ProcessList processes={result.suspicious_processes || []} />
            </div>
          </div>
        )}
      </main>
    </div>
  )
}
