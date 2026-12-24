import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Plus, Search, Pencil, Trash2, Server, Play, FileCode2 } from 'lucide-react';
import { auditsApi, devicesApi, extractApiError } from '../services/api';
import { useToast } from '../hooks/useToast';
import type { Device } from '../types';
import { DeviceModal } from '../components/DeviceModal';
import { EmptyState, LoadingSpinner } from '../components/Feedback';
import { complianceColor, formatDate, riskColor, vendorLabel } from '../utils/format';

export const DevicesPage: React.FC = () => {
  const { showToast } = useToast();
  const navigate = useNavigate();
  const [devices, setDevices] = useState<Device[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [vendorFilter, setVendorFilter] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<Device | null>(null);
  const [auditingId, setAuditingId] = useState<string | null>(null);

  const loadDevices = useCallback(async () => {
    setLoading(true);
    try {
      const data = await devicesApi.list({
        vendor: vendorFilter || undefined,
        search: search || undefined,
      });
      setDevices(data);
    } catch (err) {
      showToast(extractApiError(err), 'error');
    } finally {
      setLoading(false);
    }
  }, [vendorFilter, search, showToast]);

  useEffect(() => {
    const t = window.setTimeout(loadDevices, 180);
    return () => window.clearTimeout(t);
  }, [loadDevices]);

  const handleSave = async (payload: Parameters<typeof devicesApi.create>[0]) => {
    if (editing) {
      await devicesApi.update(editing.id, payload);
      showToast(`Updated device '${payload.name}'.`, 'success');
    } else {
      await devicesApi.create(payload);
      showToast(`Added device '${payload.name}'.`, 'success');
    }
    await loadDevices();
  };

  const handleDelete = async (dev: Device) => {
    if (!window.confirm(`Delete device '${dev.name}' and its associated audit history?`)) return;
    try {
      await devicesApi.remove(dev.id);
      showToast(`Deleted '${dev.name}'.`, 'success');
      await loadDevices();
    } catch (err) {
      showToast(extractApiError(err), 'error');
    }
  };

  const handleQuickAudit = async (dev: Device) => {
    if (!dev.latest_config_id) {
      navigate(`/upload?device=${dev.id}`);
      return;
    }
    setAuditingId(dev.id);
    try {
      const audit = await auditsApi.run(dev.latest_config_id);
      showToast(`Audit completed for ${dev.name}: ${audit.compliance_percentage.toFixed(1)}% compliance.`, 'success');
      navigate(`/audits?id=${audit.id}`);
    } catch (err) {
      showToast(extractApiError(err), 'error');
    } finally {
      setAuditingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white">Network Device Inventory</h2>
          <p className="text-sm text-slate-400">
            Simulated/sample device records for offline, read-only compliance auditing (no live SSH connections).
          </p>
        </div>
        <button
          onClick={() => {
            setEditing(null);
            setModalOpen(true);
          }}
          className="btn-primary shrink-0"
        >
          <Plus className="h-4 w-4" />
          Add Device
        </button>
      </div>

      {/* Filters */}
      <div className="cyber-card p-4 flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            className="cyber-input pl-9"
            placeholder="Search hostname, IP address, or location..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <select
          className="cyber-input sm:w-56"
          value={vendorFilter}
          onChange={(e) => setVendorFilter(e.target.value)}
        >
          <option value="">All Vendors</option>
          <option value="cisco_ios">Cisco IOS</option>
          <option value="fortinet_fortigate">Fortinet FortiGate</option>
        </select>
      </div>

      {loading ? (
        <LoadingSpinner label="Loading network device inventory..." />
      ) : devices.length === 0 ? (
        <EmptyState
          icon={<Server className="h-6 w-6" />}
          title="No matching devices"
          description="Add a Cisco IOS or Fortinet FortiGate device record to start associating configuration files and audits."
          action={
            <button onClick={() => setModalOpen(true)} className="btn-primary">
              <Plus className="h-4 w-4" /> Add First Device
            </button>
          }
        />
      ) : (
        <div className="cyber-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-900/70 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-5 py-3">Device</th>
                  <th className="px-5 py-3">Vendor / Type</th>
                  <th className="px-5 py-3">Management IP</th>
                  <th className="px-5 py-3">Configuration</th>
                  <th className="px-5 py-3">Compliance / Risk</th>
                  <th className="px-5 py-3">Last Audit</th>
                  <th className="px-5 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {devices.map((dev) => (
                  <tr key={dev.id} className="hover:bg-slate-800/35 transition-colors">
                    <td className="px-5 py-4">
                      <div className="font-semibold text-white">{dev.name}</div>
                      <div className="text-xs text-slate-400">{dev.location}</div>
                    </td>
                    <td className="px-5 py-4">
                      <div className="text-slate-200">{vendorLabel(dev.vendor)}</div>
                      <div className="text-xs text-slate-400">{dev.device_type}</div>
                    </td>
                    <td className="px-5 py-4 font-mono text-xs text-blue-300">{dev.management_ip}</td>
                    <td className="px-5 py-4">
                      {dev.latest_config_filename ? (
                        <span className="inline-flex items-center gap-1.5 text-xs text-slate-300 font-mono">
                          <FileCode2 className="h-3.5 w-3.5 text-violet-400" />
                          {dev.latest_config_filename}
                        </span>
                      ) : (
                        <span className="text-xs text-slate-500">None uploaded</span>
                      )}
                    </td>
                    <td className="px-5 py-4">
                      {dev.latest_compliance != null ? (
                        <div className="text-xs tabular-nums">
                          <span className={`font-bold ${complianceColor(dev.latest_compliance)}`}>
                            {dev.latest_compliance.toFixed(1)}%
                          </span>
                          <span className="text-slate-500"> &bull; Risk </span>
                          <span className={`font-semibold ${riskColor(dev.latest_risk_score || 0)}`}>
                            {(dev.latest_risk_score || 0).toFixed(1)}
                          </span>
                        </div>
                      ) : (
                        <span className="text-xs text-slate-500">Not audited</span>
                      )}
                    </td>
                    <td className="px-5 py-4 text-xs text-slate-400">{formatDate(dev.last_audit_date)}</td>
                    <td className="px-5 py-4">
                      <div className="flex items-center justify-end gap-1.5">
                        <button
                          onClick={() => handleQuickAudit(dev)}
                          disabled={auditingId === dev.id}
                          className="btn-secondary text-xs py-1.5 px-2.5"
                          title={dev.latest_config_id ? 'Run audit' : 'Upload config'}
                        >
                          <Play className="h-3.5 w-3.5 text-emerald-400" />
                          {auditingId === dev.id ? 'Running...' : dev.latest_config_id ? 'Audit' : 'Upload'}
                        </button>
                        <button
                          onClick={() => {
                            setEditing(dev);
                            setModalOpen(true);
                          }}
                          className="rounded-lg p-2 text-slate-400 hover:text-blue-300 hover:bg-blue-950/40 cursor-pointer"
                          title="Edit"
                        >
                          <Pencil className="h-4 w-4" />
                        </button>
                        <button
                          onClick={() => handleDelete(dev)}
                          className="rounded-lg p-2 text-slate-400 hover:text-rose-300 hover:bg-rose-950/40 cursor-pointer"
                          title="Delete"
                        >
                          <Trash2 className="h-4 w-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <DeviceModal
        open={modalOpen}
        initial={editing}
        onClose={() => setModalOpen(false)}
        onSave={handleSave}
      />
    </div>
  );
};
