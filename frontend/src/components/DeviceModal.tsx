import React, { useEffect, useState } from 'react';
import { X } from 'lucide-react';
import type { Device, VendorType } from '../types';

interface DeviceModalProps {
  open: boolean;
  initial?: Device | null;
  onClose: () => void;
  onSave: (payload: {
    name: string;
    vendor: VendorType;
    device_type: string;
    management_ip: string;
    location: string;
    status: 'active' | 'pending_audit' | 'inactive';
    description?: string;
  }) => Promise<void>;
}

export const DeviceModal: React.FC<DeviceModalProps> = ({ open, initial, onClose, onSave }) => {
  const [name, setName] = useState('');
  const [vendor, setVendor] = useState<VendorType>('cisco_ios');
  const [deviceType, setDeviceType] = useState('Router');
  const [managementIp, setManagementIp] = useState('');
  const [location, setLocation] = useState('HQ Data Center');
  const [status, setStatus] = useState<'active' | 'pending_audit' | 'inactive'>('pending_audit');
  const [description, setDescription] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (initial) {
      setName(initial.name);
      setVendor(initial.vendor);
      setDeviceType(initial.device_type);
      setManagementIp(initial.management_ip);
      setLocation(initial.location);
      setStatus(initial.status);
      setDescription(initial.description || '');
    } else {
      setName('');
      setVendor('cisco_ios');
      setDeviceType('Router');
      setManagementIp('');
      setLocation('HQ Data Center');
      setStatus('pending_audit');
      setDescription('');
    }
    setError('');
  }, [initial, open]);

  if (!open) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError('');
    try {
      await onSave({
        name: name.trim(),
        vendor,
        device_type: deviceType.trim(),
        management_ip: managementIp.trim(),
        location: location.trim(),
        status,
        description: description.trim() || undefined,
      });
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save device.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className="cyber-card w-full max-w-lg p-6">
        <div className="flex items-center justify-between mb-5">
          <h2 className="text-lg font-semibold text-white">
            {initial ? 'Edit Network Device' : 'Add Network Device'}
          </h2>
          <button onClick={onClose} className="text-slate-400 hover:text-white cursor-pointer" aria-label="Close">
            <X className="h-5 w-5" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          {error && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-950/60 px-3 py-2 text-xs text-rose-200">
              {error}
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Device Name</label>
              <input className="cyber-input" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. BR-FW-01" required />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Vendor</label>
              <select className="cyber-input" value={vendor} onChange={(e) => setVendor(e.target.value as VendorType)}>
                <option value="cisco_ios">Cisco IOS</option>
                <option value="fortinet_fortigate">Fortinet FortiGate</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Device Type</label>
              <input className="cyber-input" value={deviceType} onChange={(e) => setDeviceType(e.target.value)} placeholder="Router / Switch / Firewall" required />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Management IP</label>
              <input className="cyber-input font-mono" value={managementIp} onChange={(e) => setManagementIp(e.target.value)} placeholder="10.10.0.10" required />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Location</label>
              <input className="cyber-input" value={location} onChange={(e) => setLocation(e.target.value)} required />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Status</label>
              <select className="cyber-input" value={status} onChange={(e) => setStatus(e.target.value as 'active' | 'pending_audit' | 'inactive')}>
                <option value="active">Active</option>
                <option value="pending_audit">Pending Audit</option>
                <option value="inactive">Inactive</option>
              </select>
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Notes / Description</label>
            <textarea className="cyber-input min-h-[72px]" value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Simulated device record (read-only offline auditing)." />
          </div>

          <div className="flex justify-end gap-2.5 pt-2">
            <button type="button" onClick={onClose} className="btn-secondary">Cancel</button>
            <button type="submit" disabled={saving} className="btn-primary">
              {saving ? 'Saving...' : initial ? 'Save Changes' : 'Create Device'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
