import React, { useEffect, useRef, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { UploadCloud, FileCode2, ShieldCheck, CheckCircle2, AlertCircle, Play, Code2 } from 'lucide-react';
import { auditsApi, configsApi, devicesApi, extractApiError } from '../services/api';
import { useToast } from '../hooks/useToast';
import type { ConfigurationDetail, ConfigurationSummary, Device } from '../types';
import { formatBytes, formatDate, vendorLabel } from '../utils/format';

export const ConfigUploadPage: React.FC = () => {
  const { showToast } = useToast();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [devices, setDevices] = useState<Device[]>([]);
  const [configs, setConfigs] = useState<ConfigurationSummary[]>([]);
  const [selectedDeviceId, setSelectedDeviceId] = useState(searchParams.get('device') || '');
  const [vendorOverride, setVendorOverride] = useState('auto');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [localPreview, setLocalPreview] = useState('');
  const [progress, setProgress] = useState(0);
  const [uploading, setUploading] = useState(false);
  const [runningAudit, setRunningAudit] = useState(false);
  const [error, setError] = useState('');
  const [uploadedDetail, setUploadedDetail] = useState<ConfigurationDetail | null>(null);
  const [showNormalized, setShowNormalized] = useState(false);

  const refreshLists = async () => {
    const [d, c] = await Promise.all([devicesApi.list(), configsApi.list()]);
    setDevices(d);
    setConfigs(c);
  };

  useEffect(() => {
    refreshLists().catch((err) => showToast(extractApiError(err), 'error'));
  }, []);

  const handleFilePick = (file: File | null) => {
    setError('');
    setUploadedDetail(null);
    setProgress(0);
    if (!file) return;

    const lower = file.name.toLowerCase();
    if (!lower.endsWith('.txt') && !lower.endsWith('.cfg')) {
      setError('Unsupported file format. Only .txt and .cfg plain-text configuration files are allowed.');
      setSelectedFile(null);
      setLocalPreview('');
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      setError('File exceeds the 5 MB upload size limit.');
      setSelectedFile(null);
      setLocalPreview('');
      return;
    }

    setSelectedFile(file);
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : '';
      setLocalPreview(text.split(/\r?\n/).slice(0, 80).join('\n'));
    };
    reader.readAsText(file);
  };

  const handleUpload = async () => {
    if (!selectedFile) return;
    setUploading(true);
    setError('');
    setProgress(5);
    try {
      const detail = await configsApi.upload(
        selectedFile,
        selectedDeviceId || undefined,
        vendorOverride,
        (pct) => setProgress(pct)
      );
      setUploadedDetail(detail);
      setProgress(100);
      showToast(`Uploaded and parsed '${detail.original_filename}' as ${vendorLabel(detail.vendor)}.`, 'success');
      await refreshLists();
    } catch (err) {
      const msg = extractApiError(err);
      setError(msg);
      showToast(msg, 'error');
      setProgress(0);
    } finally {
      setUploading(false);
    }
  };

  const handleRunAudit = async (configId: string) => {
    setRunningAudit(true);
    try {
      const audit = await auditsApi.run(configId);
      showToast(`Compliance audit completed (${audit.compliance_percentage.toFixed(1)}%).`, 'success');
      navigate(`/audits?id=${audit.id}`);
    } catch (err) {
      showToast(extractApiError(err), 'error');
    } finally {
      setRunningAudit(false);
    }
  };

  const inspectConfig = async (configId: string) => {
    try {
      const detail = await configsApi.get(configId);
      setUploadedDetail(detail);
      setLocalPreview(detail.preview_text);
      setShowNormalized(false);
    } catch (err) {
      showToast(extractApiError(err), 'error');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white">Configuration Upload &amp; Parser</h2>
        <p className="text-sm text-slate-400">
          Safely upload Cisco IOS or Fortinet FortiGate files (.txt, .cfg, max 5 MB). Uploaded commands are never executed.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Upload panel */}
        <div className="lg:col-span-5 cyber-card p-6 space-y-5">
          <div
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              handleFilePick(e.dataTransfer.files?.[0] || null);
            }}
            onClick={() => fileInputRef.current?.click()}
            className="border-2 border-dashed border-slate-700 hover:border-blue-500/60 bg-slate-900/50 rounded-xl p-8 text-center cursor-pointer transition-colors"
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".txt,.cfg"
              className="hidden"
              onChange={(e) => handleFilePick(e.target.files?.[0] || null)}
            />
            <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-blue-500/15 text-blue-400 border border-blue-500/30">
              <UploadCloud className="h-6 w-6" />
            </div>
            {selectedFile ? (
              <div>
                <p className="text-sm font-semibold text-white">{selectedFile.name}</p>
                <p className="text-xs text-slate-400 mt-1">{formatBytes(selectedFile.size)} &bull; Click to replace</p>
              </div>
            ) : (
              <div>
                <p className="text-sm font-medium text-slate-200">Drop .txt or .cfg file here, or click to browse</p>
                <p className="text-xs text-slate-500 mt-1">Auto-detects Cisco IOS &amp; Fortinet FortiGate</p>
              </div>
            )}
          </div>

          <div className="space-y-3.5">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Associate With Device (optional)</label>
              <select className="cyber-input" value={selectedDeviceId} onChange={(e) => setSelectedDeviceId(e.target.value)}>
                <option value="">— Unlinked Upload —</option>
                {devices.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name} ({vendorLabel(d.vendor)} &bull; {d.management_ip})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Vendor Detection Mode</label>
              <select className="cyber-input" value={vendorOverride} onChange={(e) => setVendorOverride(e.target.value)}>
                <option value="auto">Auto-Detect Vendor Format (Recommended)</option>
                <option value="cisco_ios">Manual Override: Cisco IOS</option>
                <option value="fortinet_fortigate">Manual Override: Fortinet FortiGate</option>
              </select>
            </div>
          </div>

          {error && (
            <div className="flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-950/60 p-3 text-xs text-rose-200">
              <AlertCircle className="h-4 w-4 shrink-0 mt-0.5 text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          {progress > 0 && (
            <div>
              <div className="flex justify-between text-xs text-slate-400 mb-1">
                <span>Upload &amp; Parse Progress</span>
                <span>{progress}%</span>
              </div>
              <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
                <div
                  className="h-full bg-gradient-to-r from-blue-500 to-violet-500 transition-all duration-200"
                  style={{ width: `${progress}%` }}
                />
              </div>
            </div>
          )}

          <button
            onClick={handleUpload}
            disabled={!selectedFile || uploading}
            className="btn-primary w-full py-2.5"
          >
            <UploadCloud className="h-4 w-4" />
            {uploading ? 'Uploading & Parsing...' : 'Upload & Parse Configuration'}
          </button>

          {uploadedDetail && (
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/25 p-4 space-y-2.5">
              <div className="flex items-center gap-2 text-emerald-300 text-sm font-semibold">
                <CheckCircle2 className="h-4 w-4" />
                Parsed Successfully
              </div>
              <div className="grid grid-cols-2 gap-2 text-xs text-slate-300">
                <div><span className="text-slate-500">Vendor:</span> {vendorLabel(uploadedDetail.vendor)}</div>
                <div><span className="text-slate-500">Confidence:</span> {uploadedDetail.detection_confidence}</div>
                <div><span className="text-slate-500">Hostname:</span> {uploadedDetail.hostname_detected || 'Unknown'}</div>
                <div><span className="text-slate-500">Lines:</span> {uploadedDetail.line_count}</div>
              </div>
              <button
                onClick={() => handleRunAudit(uploadedDetail.id)}
                disabled={runningAudit}
                className="btn-primary w-full mt-2"
              >
                <ShieldCheck className="h-4 w-4" />
                {runningAudit ? 'Running Deterministic Audit...' : 'Run Security Audit Now'}
              </button>
            </div>
          )}
        </div>

        {/* Preview / Normalized JSON panel */}
        <div className="lg:col-span-7 cyber-card p-6 flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
            <div>
              <h3 className="text-sm font-semibold text-white">Configuration &amp; Normalized JSON Preview</h3>
              <p className="text-xs text-slate-400">
                {uploadedDetail
                  ? `Showing ${uploadedDetail.original_filename} (${vendorLabel(uploadedDetail.vendor)})`
                  : 'Select a file to preview lines before uploading'}
              </p>
            </div>
            {uploadedDetail?.normalized_json && (
              <div className="flex rounded-lg bg-slate-900 border border-slate-800 p-0.5 text-xs">
                <button
                  onClick={() => setShowNormalized(false)}
                  className={`px-3 py-1.5 rounded-md cursor-pointer ${!showNormalized ? 'bg-blue-600 text-white' : 'text-slate-400'}`}
                >
                  Raw Text
                </button>
                <button
                  onClick={() => setShowNormalized(true)}
                  className={`px-3 py-1.5 rounded-md cursor-pointer inline-flex items-center gap-1 ${showNormalized ? 'bg-violet-600 text-white' : 'text-slate-400'}`}
                >
                  <Code2 className="h-3.5 w-3.5" /> Normalized JSON
                </button>
              </div>
            )}
          </div>

          <pre className="flex-1 min-h-[340px] max-h-[500px] overflow-auto rounded-xl bg-[#070b14] border border-slate-800/80 p-4 text-xs font-mono text-slate-300 leading-relaxed whitespace-pre">
            {showNormalized && uploadedDetail?.normalized_json
              ? JSON.stringify(uploadedDetail.normalized_json, null, 2)
              : localPreview || '! No configuration loaded yet.\n! Drop a Cisco IOS or Fortinet FortiGate config file on the left, or click any stored config below.'}
          </pre>
        </div>
      </div>

      {/* Stored configurations table */}
      <div className="cyber-card overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800/70">
          <h3 className="text-sm font-semibold text-white">Stored Configurations</h3>
          <p className="text-xs text-slate-400">Previously uploaded and normalized configuration snapshots</p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-900/70 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-5 py-3">File</th>
                <th className="px-5 py-3">Device / Host</th>
                <th className="px-5 py-3">Vendor (Confidence)</th>
                <th className="px-5 py-3">Size / Lines</th>
                <th className="px-5 py-3">Uploaded</th>
                <th className="px-5 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {configs.map((c) => (
                <tr key={c.id} className="hover:bg-slate-800/35">
                  <td className="px-5 py-3.5 font-mono text-xs text-white">
                    <span className="inline-flex items-center gap-1.5">
                      <FileCode2 className="h-3.5 w-3.5 text-blue-400" />
                      {c.original_filename}
                    </span>
                  </td>
                  <td className="px-5 py-3.5 text-slate-300 text-xs">{c.device_name || c.hostname_detected || 'Unlinked'}</td>
                  <td className="px-5 py-3.5 text-xs text-slate-300">
                    {vendorLabel(c.vendor)}{' '}
                    <span className="text-slate-500">({c.detection_confidence})</span>
                  </td>
                  <td className="px-5 py-3.5 text-xs text-slate-400 tabular-nums">
                    {formatBytes(c.file_size_bytes)} &bull; {c.line_count} lines
                  </td>
                  <td className="px-5 py-3.5 text-xs text-slate-400">{formatDate(c.uploaded_at)}</td>
                  <td className="px-5 py-3.5 text-right">
                    <div className="inline-flex gap-2">
                      <button onClick={() => inspectConfig(c.id)} className="btn-secondary text-xs py-1 px-2.5">
                        Preview
                      </button>
                      <button onClick={() => handleRunAudit(c.id)} disabled={runningAudit} className="btn-primary text-xs py-1 px-2.5">
                        <Play className="h-3 w-3" /> Audit
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
