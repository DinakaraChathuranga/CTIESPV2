// src/views.jsx
import { useEffect, useMemo, useState } from 'react';
import { format, formatDistanceToNow } from 'date-fns';
import {
  T, Badge, Btn, Card, Inp, Sel, Textarea, Lbl, Modal, SectionHead,
  Empty, LoadingPage, KV, StatusDot, FilterTabs, PriorityBar,
  useConfirm, useAsync, KevBadge, EpssTag, CvssTag, AssetTag, ScoreDot, SkeletonCard,
} from './ui.jsx';
import {
  clientsAPI, cvesAPI, alertsAPI, reportsAPI, samplesAPI, systemAPI, authAPI, notificationsAPI,
  patchTuesdayAPI,
} from './api.js';

const fmt = d => d ? format(new Date(d), 'dd MMM yyyy HH:mm') : '—';
const ago = d => d ? formatDistanceToNow(new Date(d), { addSuffix: true }) : '—';
const pct = v => `${Math.round(Math.min(1, Number(v || 0)) * 100)}%`;
const sevOptions = ['', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

const INIT_CVE = {
  cve_ids: '', title: '', vuln_type: '', severity: 'CRITICAL', cvss_score: '',
  affected_products: '', cpe_strings: '', description: '', impact: '',
  attack_vector: 'Remote (Unauthenticated)', remediation: '', refs: '',
  direct_client_id: '', direct_asset_name: '',
};

// Scheduled AI screening (cheap model, every 3h) result for a CVE
function AIScreenTag({ cve }) {
  if (!cve.ai_screened_at) return <Tag color={T.muted}>AI screen: queued</Tag>;
  if (cve.ai_screen_result?.skipped === 'excluded') return <Tag color={T.muted}>AI screen: excluded ({cve.ai_screen_result.keyword})</Tag>;
  const matches = cve.ai_screen_result?.matches || [];
  const hits = matches.filter(m => m.verdict === 'MATCHED').length;
  if (hits) return <Tag color={T.orange}>AI screen: {hits} asset match{hits > 1 ? 'es' : ''}</Tag>;
  if (matches.length) return <Tag color={T.yellow}>AI screen: uncertain</Tag>;
  return <Tag color={T.green}>AI screen: no client match</Tag>;
}

function AIScreenMatches({ cve }) {
  const matches = cve.ai_screen_result?.matches || [];
  if (!cve.ai_screened_at) return null;
  return (
    <div style={{ margin: '8px 0 10px' }}>
      <SmallMuted>
        {cve.ai_screen_result?.skipped === 'excluded'
          ? `AI screening skipped: matches exclusion keyword '${cve.ai_screen_result.keyword}'`
          : cve.ai_screen_result?.candidates === 0
            ? 'AI screening: no related client asset, so no AI call was needed'
            : `AI screening (${cve.ai_screen_model || 'model'}): ${matches.length ? '' : 'no client asset affected'}`}
      </SmallMuted>
      {matches.map((m, i) => (
        <div key={i} style={{ fontFamily: T.head, fontSize: 12, color: T.subtle, marginTop: 4 }}>
          <b style={{ color: m.verdict === 'MATCHED' ? T.orange : T.yellow }}>{m.verdict}</b> {Math.round((m.confidence || 0) * 100)}% · {m.asset_name} ({(m.clients || []).join(', ')}) — {m.reason}
        </div>
      ))}
    </div>
  );
}

function SmallMuted({ children }) {
  return <span style={{ fontFamily: T.mono, fontSize: 10, color: T.muted }}>{children}</span>;
}

function Tag({ children, color = T.subtle }) {
  return (
    <span style={{
      background: T.surface, border: `1px solid ${T.border}`, borderRadius: 5,
      padding: '2px 7px', fontFamily: T.mono, fontSize: 10, color,
      display: 'inline-flex', gap: 5, alignItems: 'center',
    }}>{children}</span>
  );
}

function AIStatus({ alert, compact }) {
  if (!alert?.ai_verdict) {
    return <Tag><span style={{ color: T.muted }}>AI: not checked</span></Tag>;
  }
  const v = alert.ai_verdict;
  const color = v === 'MATCHED' ? T.green : v === 'NOT_MATCHED' ? T.red : v === 'UNCERTAIN' ? T.orange : T.muted;
  const icon = v === 'MATCHED' ? '✓' : v === 'NOT_MATCHED' ? '✗' : '?';
  const conf = alert.ai_confidence != null ? ` ${pct(alert.ai_confidence)}` : '';
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
      <Tag color={color}>AI: {v} {icon}{conf}</Tag>
      {!compact && alert.ai_reason && (
        <span style={{ fontFamily: T.head, fontSize: 11, color: T.muted, fontStyle: 'italic' }}>
          {alert.ai_reason.slice(0, 80)}{alert.ai_reason.length > 80 ? '…' : ''}
        </span>
      )}
    </span>
  );
}

// Returns true when the AI verdict is MATCHED or APPROVED — normal approve applies.
// Override button is shown only when this returns false.
function isVerdictPositive(verdict) {
  if (!verdict) return false;
  const v = verdict.toUpperCase();
  return v.includes('MATCH') || v.includes('APPROVE');
}

// ── Override & Approve modal ───────────────────────────────────────────────────
function OverrideApproveModal({ alert, onClose, toast, reload }) {
  const [reason, setReason] = useState('');
  const [working, setWorking] = useState(false);
  const cve = alert.cve || {};

  const submit = async () => {
    if (!reason.trim()) { toast('A reason is required to override', 'error'); return; }
    setWorking(true);
    try {
      await alertsAPI.overrideApprove(alert.id, reason.trim());
      toast('Override approved — report queued', 'success');
      reload();
      onClose();
    } catch (e) {
      toast(e.message, 'error');
    } finally {
      setWorking(false);
    }
  };

  return (
    <Modal onClose={onClose} width={540}>
      {/* Warning header */}
      <div style={{ background: '#451a03', border: `1px solid ${T.orange}`, borderRadius: 8, padding: '12px 16px', marginBottom: 20, display: 'flex', gap: 10, alignItems: 'flex-start' }}>
        <span style={{ fontSize: 18, flexShrink: 0 }}>⚠</span>
        <div>
          <div style={{ fontFamily: T.head, fontWeight: 700, color: T.orange, fontSize: 14, marginBottom: 4 }}>Override &amp; Approve — Bypass AI Verification</div>
          <div style={{ fontFamily: T.head, fontSize: 12, color: '#fdba74', lineHeight: 1.6 }}>
            The AI verdict for this alert is <strong style={{ color: T.orange }}>{alert.ai_verdict || 'not checked'}</strong>.
            Approving will bypass AI verification and queue a report to the client.
            This action is fully audited — your username, timestamp, and reason are recorded.
          </div>
        </div>
      </div>

      {/* Alert summary */}
      <div style={{ background: T.surface, borderRadius: 6, padding: '10px 14px', marginBottom: 16 }}>
        <div style={{ fontFamily: T.mono, fontSize: 11, color: T.red, marginBottom: 4 }}>{cve.cve_ids || alert.id}</div>
        <div style={{ fontFamily: T.head, fontSize: 13, color: T.text, fontWeight: 600 }}>{cve.title || 'Untitled CVE'}</div>
        <div style={{ fontFamily: T.mono, fontSize: 11, color: T.muted, marginTop: 4 }}>
          Client: {alert.client?.name || '—'} · Score: {Math.round((alert.match_score || 0) * 100)}%
        </div>
      </div>

      {/* Reason input */}
      <div style={{ marginBottom: 16 }}>
        <label style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, textTransform: 'uppercase', letterSpacing: '.07em', display: 'block', marginBottom: 6 }}>
          Override Reason <span style={{ color: T.orange }}>*</span>
        </label>
        <textarea
          value={reason}
          onChange={e => setReason(e.target.value)}
          placeholder="Explain why this alert should be approved despite a non-positive AI verdict…"
          rows={4}
          style={{
            width: '100%', boxSizing: 'border-box', background: '#0d1520',
            border: `1px solid ${reason.trim() ? T.orange : T.border}`, borderRadius: 8,
            padding: '10px 12px', fontFamily: T.head, fontSize: 13, color: T.text,
            resize: 'vertical', outline: 'none',
          }}
        />
      </div>

      {/* Acknowledgement */}
      <div style={{ background: '#1c0a00', border: `1px solid ${T.orange}44`, borderRadius: 6, padding: '10px 14px', marginBottom: 20 }}>
        <span style={{ fontFamily: T.head, fontSize: 12, color: '#fdba74', lineHeight: 1.6 }}>
          I understand this bypasses AI verification and I accept responsibility for this override.
        </span>
      </div>

      <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
        <Btn variant="ghost" onClick={onClose}>Cancel</Btn>
        <Btn variant="orange" onClick={submit} loading={working} disabled={!reason.trim()}>
          Override &amp; Approve — bypass AI verification
        </Btn>
      </div>
    </Modal>
  );
}

function MatchInfo({ alert }) {
  const score = Math.round(Math.min(1, Number(alert.match_score || 0)) * 100);
  const methodColor = alert.match_method === 'cpe' ? T.teal : '#7c3aed';
  const decColor = alert.match_decision === 'confirmed_match' ? T.green
    : alert.match_decision === 'needs_review' ? T.yellow : T.muted;
  return (
    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 6, alignItems: 'center' }}>
      <Tag color={methodColor}>{alert.match_method || 'match'}</Tag>
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
        <ScoreDot score={alert.match_score} />
        <Tag>{score}%</Tag>
      </span>
      {alert.match_decision && <Tag color={decColor}>{alert.match_decision}</Tag>}
      <AIStatus alert={alert} compact />
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
// DASHBOARD
// ═══════════════════════════════════════════════════════════════════════════════

export function Dashboard({ setView }) {
  const { data: stats, reload } = useAsync(() => systemAPI.stats(), []);
  const { data: alerts, reload: reloadAlerts } = useAsync(() => alertsAPI.list({ limit: 8 }), []);
  const { data: cves } = useAsync(() => cvesAPI.list({ limit: 6 }), []);
  const { data: health } = useAsync(() => systemAPI.health(), []);
  const [polling, setPolling] = useState(false);

  useEffect(() => {
    const t = setInterval(() => { reload(); reloadAlerts(); }, 25000);
    return () => clearInterval(t);
  }, []);

  const triggerPoll = async () => {
    setPolling(true);
    try {
      await cvesAPI.poll('all');
      setTimeout(() => { reload(); reloadAlerts(); }, 4000);
    } finally {
      setTimeout(() => setPolling(false), 3000);
    }
  };

  const s = stats || {};

  const pollAgo = (ts) => {
    if (!ts) return { label: 'Never', color: T.red };
    const ms = Date.now() - new Date(ts).getTime();
    const h = ms / 3600000;
    const color = h <= 7 ? T.green : h <= 24 ? T.yellow : T.red;
    return { label: ago(ts), color };
  };
  const nvdPoll  = pollAgo(s.last_poll_nvd);
  const cisaPoll = pollAgo(s.last_poll_cisa);
  const rssPoll  = pollAgo(s.last_poll_rss);

  const StatCard = ({ label, value, sub, trend, color, icon, pct: barPct }) => (
    <Card glow={color + '18'} style={{ flex: 1, borderTop: `3px solid ${color}`, padding: '18px 20px 0', overflow: 'hidden', transition: 'box-shadow .2s' }}
      onMouseEnter={e => e.currentTarget.style.boxShadow = `0 0 28px ${color}28`}
      onMouseLeave={e => e.currentTarget.style.boxShadow = `0 0 22px ${color}18`}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 10 }}>
        <div>
          <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, textTransform: 'uppercase', letterSpacing: '.1em', marginBottom: 8 }}>{label}</div>
          <div style={{ fontFamily: T.head, fontSize: 36, fontWeight: 800, color, lineHeight: 1 }}>{value ?? '—'}</div>
          {sub && <div style={{ fontFamily: T.head, fontSize: 12, color: T.muted, marginTop: 5 }}>{sub}</div>}
          {trend && <div style={{ fontFamily: T.mono, fontSize: 10, color: T.subtle, marginTop: 4 }}>{trend}</div>}
        </div>
        <span style={{ fontSize: 26, opacity: .15 }}>{icon}</span>
      </div>
      <div style={{ height: 3, background: T.border, margin: '12px -20px 0', borderRadius: 0 }}>
        <div style={{ width: `${Math.min(100, barPct || 0)}%`, height: '100%', background: color, transition: 'width .5s ease' }} />
      </div>
    </Card>
  );

  return (
    <div className="slide-in" style={{ padding: 32 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 28 }}>
        <div>
          <h1 style={{ fontFamily: T.head, fontSize: 26, fontWeight: 800, color: T.text }}>Operations Dashboard</h1>
          <div style={{ fontFamily: T.mono, fontSize: 11, color: T.muted, marginTop: 4 }}>{new Date().toUTCString()}</div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          {health && (
            <div style={{ display: 'flex', gap: 10, alignItems: 'center', background: T.surface, border: `1px solid ${T.border}`, borderRadius: 8, padding: '6px 14px' }}>
              {[['DB', health.db], ['Redis', health.redis], ['Model', health.embedding_model_loaded]].map(([k, ok]) => (
                <div key={k} style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                  <div style={{ width: 6, height: 6, borderRadius: '50%', background: ok ? T.green : T.red }} />
                  <span style={{ fontFamily: T.mono, fontSize: 9, color: T.muted }}>{k}</span>
                </div>
              ))}
            </div>
          )}
          <Btn variant="ghost" onClick={triggerPoll} loading={polling} sm>⟳ Poll All Feeds</Btn>
        </div>
      </div>

      <div style={{ display: 'flex', gap: 16, marginBottom: 16 }}>
        <StatCard label="Clients" value={s.clients} icon="◈" color={T.blue} sub="Monitored" trend="Active asset registrations" barPct={Math.min(100, (s.clients || 0) * 5)} />
        <StatCard label="Pending Alerts" value={s.alerts_pending} icon="◎" color={T.orange} sub="Awaiting review" trend={`${s.alerts_approved || 0} approved this week`} barPct={Math.min(100, (s.alerts_pending || 0) * 2)} />
        <StatCard label="Critical CVEs" value={s.critical_cves} icon="◉" color={T.red} sub={`${s.kev_cves || 0} in CISA KEV`} trend="Actively exploited in the wild" barPct={Math.min(100, (s.critical_cves || 0) * 3)} />
        <StatCard label="Reports Sent" value={s.reports_sent} icon="▣" color={T.green} sub={`${s.reports_draft || 0} drafts pending`} trend="Advisory emails delivered" barPct={Math.min(100, ((s.reports_sent || 0) / Math.max(1, (s.reports_sent || 0) + (s.reports_draft || 0))) * 100)} />
      </div>

      {/* Feed Status row */}
      <div style={{ display: 'flex', gap: 10, marginBottom: 24, alignItems: 'center' }}>
        <span style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, textTransform: 'uppercase', letterSpacing: '.08em' }}>Feed Status:</span>
        {[['NVD', nvdPoll], ['CISA', cisaPoll], ['RSS', rssPoll]].map(([name, p]) => (
          <span key={name} style={{
            display: 'inline-flex', alignItems: 'center', gap: 5,
            background: T.surface, border: `1px solid ${p.color}44`,
            borderRadius: 20, padding: '3px 10px',
            fontFamily: T.mono, fontSize: 10, color: p.color,
          }}>
            <span style={{ width: 6, height: 6, borderRadius: '50%', background: p.color, display: 'inline-block' }} />
            {name}: {p.label}
          </span>
        ))}
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1.3fr 1fr', gap: 20 }}>
        <Card>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
            <div style={{ fontFamily: T.head, fontWeight: 700, fontSize: 15, color: T.text }}>Recent Alerts</div>
            <Btn sm onClick={() => setView('alerts')}>View all →</Btn>
          </div>
          {(alerts || []).length === 0 ? <div style={{ fontFamily: T.head, color: T.muted, fontSize: 13, textAlign: 'center', padding: '24px 0' }}>No alerts yet</div> : (alerts || []).map(a => (
            <div key={a.id} style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '10px 0', borderBottom: `1px solid ${T.border}` }}>
              <StatusDot status={a.status} pulse={a.status === 'pending'} />
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontFamily: T.head, fontSize: 12, color: T.text, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{a.cve?.cve_ids} — {a.cve?.title?.slice(0, 70)}</div>
                <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted }}>{a.client?.name} · {a.match_method} ({pct(a.match_score)}) · {ago(a.created_at)}</div>
              </div>
              <Badge sev={a.cve?.severity} />
            </div>
          ))}
        </Card>

        <Card>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
            <div style={{ fontFamily: T.head, fontWeight: 700, fontSize: 15, color: T.text }}>Latest CVEs</div>
            <Btn sm onClick={() => setView('feed')}>Feed →</Btn>
          </div>
          {(cves || []).map(c => (
            <div key={c.id} style={{ padding: '9px 0', borderBottom: `1px solid ${T.border}` }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, marginBottom: 4 }}>
                <div style={{ fontFamily: T.mono, fontSize: 10, color: T.red }}>{c.cve_ids}</div>
                <div style={{ display: 'flex', gap: 6 }}>{c.is_kev && <Tag color={T.red}>KEV</Tag>}<Badge sev={c.severity} /></div>
              </div>
              <div style={{ fontFamily: T.head, fontSize: 12, color: T.text, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{c.title}</div>
              <PriorityBar score={c.priority_score} />
            </div>
          ))}
        </Card>
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
// CLIENTS
// ═══════════════════════════════════════════════════════════════════════════════

export function Clients({ toast, isAdmin }) {
  const [search, setSearch] = useState('');
  const { data: list, reload, loading } = useAsync(() => clientsAPI.list({ search: search || undefined }), [search]);
  const { confirm, Dialog } = useConfirm();
  const [modal, setModal] = useState(null);
  const [form, setForm] = useState({ name: '', email: '', email_cc: '', company: '' });
  const [saving, setSaving] = useState(false);
  const [assetInput, setAssetInput] = useState({});
  const [assetCpe, setAssetCpe] = useState({});
  const [importModal, setImportModal] = useState(null);
  const [importFile, setImportFile] = useState(null);
  const [importRows, setImportRows] = useState(0);
  const [importMode, setImportMode] = useState('merge');
  const [importing, setImporting] = useState(false);

  const openNew = () => { setForm({ name: '', email: '', email_cc: '', company: '', auto_send: false }); setModal('new'); };
  const openEdit = c => { setForm({ name: c.name, email: c.email, email_cc: c.email_cc || '', company: c.company || '', auto_send: !!c.auto_send }); setModal(c.id); };

  const toggleAutoSend = async c => {
    try {
      await clientsAPI.update(c.id, {
        name: c.name, email: c.email, email_cc: c.email_cc || '',
        company: c.company || '', auto_send: !c.auto_send,
      });
      toast(c.auto_send ? 'Auto-send disabled' : 'Auto-send enabled — pipeline will now auto-process qualified alerts');
      reload();
    } catch (e) { toast(e.message, 'error'); }
  };

  const save = async () => {
    if (!form.name || !form.email) return toast('Name and email required', 'error');
    setSaving(true);
    try {
      modal === 'new' ? await clientsAPI.create(form) : await clientsAPI.update(modal, form);
      toast(modal === 'new' ? 'Client created' : 'Client updated');
      setModal(null); reload();
    } catch (e) { toast(e.message, 'error'); }
    finally { setSaving(false); }
  };

  const del = c => confirm(`Delete "${c.name}" and all their alerts/reports?`, async () => {
    try { await clientsAPI.delete(c.id); toast('Deleted'); reload(); }
    catch (e) { toast(e.message, 'error'); }
  });

  const _assetPayload = a => ({ asset_name: a.asset_name, cpe_string: a.cpe_string, excluded: a.excluded || false });

  const addAsset = async client => {
    const name = (assetInput[client.id] || '').trim();
    if (!name) return;
    const cpe = (assetCpe[client.id] || '').trim() || null;
    const updated = [...(client.assets || []).map(_assetPayload), { asset_name: name, cpe_string: cpe, excluded: false }];
    try {
      await clientsAPI.setAssets(client.id, updated);
      setAssetInput(v => ({ ...v, [client.id]: '' }));
      setAssetCpe(v => ({ ...v, [client.id]: '' }));
      toast('Asset added — embedding in background');
      reload();
    } catch (e) { toast(e.message, 'error'); }
  };

  const removeAsset = async (client, assetName) => {
    const updated = (client.assets || []).filter(a => a.asset_name !== assetName).map(_assetPayload);
    try { await clientsAPI.setAssets(client.id, updated); reload(); }
    catch (e) { toast(e.message, 'error'); }
  };

  const toggleExcluded = async (client, assetId) => {
    const updated = (client.assets || []).map(a => ({
      ..._assetPayload(a),
      excluded: a.id === assetId ? !a.excluded : a.excluded,
    }));
    try {
      await clientsAPI.setAssets(client.id, updated);
      reload();
    } catch (e) { toast(e.message, 'error'); }
  };

  const _countCsvRows = text => {
    const lines = text.split(/\r?\n/).filter(l => l.trim());
    if (!lines.length) return 0;
    const firstLower = lines[0].toLowerCase();
    const hasHeader = ['asset', 'name', 'product', 'cpe'].some(kw => firstLower.includes(kw));
    return hasHeader ? lines.length - 1 : lines.length;
  };

  const handleImportFile = file => {
    setImportFile(file);
    const reader = new FileReader();
    reader.onload = e => setImportRows(_countCsvRows(e.target.result || ''));
    reader.readAsText(file);
  };

  const closeImportModal = () => { setImportModal(null); setImportFile(null); setImportRows(0); setImportMode('merge'); };

  const submitImport = async clientId => {
    if (!importFile) return;
    setImporting(true);
    try {
      const r = await clientsAPI.importCsv(clientId, importFile, importMode);
      const msg = importMode === 'replace'
        ? `Imported ${r.imported} assets (replaced all)`
        : `Imported ${r.imported} new assets${r.skipped ? `, ${r.skipped} already existed` : ''}`;
      toast(msg, 'success');
      closeImportModal();
      reload();
    } catch (e) { toast(e.message, 'error'); }
    finally { setImporting(false); }
  };

  return (
    <div className="slide-in" style={{ padding: 32 }}>
      <SectionHead title="Clients & Asset Registry" sub="Search clients and assets. Only security admins can edit the asset registry." action={isAdmin ? <Btn variant="primary" onClick={openNew}>+ Add Client</Btn> : null} />

      <Card style={{ marginBottom: 18, padding: 14 }}><Inp value={search} onChange={e => setSearch(e.target.value)} placeholder="Search client, company, email, asset, or CPE…" /></Card>

      {isAdmin && (modal === 'new' || (modal && modal !== 'new')) && (
        <Modal title={modal === 'new' ? 'New Client' : 'Edit Client'} onClose={() => setModal(null)}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div><Lbl>Client Name *</Lbl><Inp value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} placeholder="Acme Corporation" /></div>
            <div><Lbl>TO — Security Contact Email *</Lbl><Inp value={form.email} onChange={e => setForm(f => ({ ...f, email: e.target.value }))} placeholder="email1@acme.com, email2@acme.com" /></div>
            <div><Lbl>CC — Additional Recipients (optional)</Lbl><Inp value={form.email_cc} onChange={e => setForm(f => ({ ...f, email_cc: e.target.value }))} placeholder="cc1@acme.com, cc2@acme.com" /></div>
            <div><Lbl>Company / Division</Lbl><Inp value={form.company} onChange={e => setForm(f => ({ ...f, company: e.target.value }))} placeholder="Optional" /></div>
            <label style={{ display: 'flex', alignItems: 'center', gap: 10, cursor: 'pointer', padding: '10px 12px', background: T.surface, borderRadius: 8, border: `1px solid ${form.auto_send ? T.green : T.border}` }}>
              <input type="checkbox" checked={form.auto_send} onChange={e => setForm(f => ({ ...f, auto_send: e.target.checked }))} style={{ width: 16, height: 16, cursor: 'pointer' }} />
              <div>
                <div style={{ fontFamily: T.head, fontWeight: 600, fontSize: 13, color: form.auto_send ? T.green : T.text }}>Auto-Send Reports</div>
                <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted }}>Pipeline auto-verifies alerts and sends reports without manual approval</div>
              </div>
            </label>
          </div>
          <div style={{ display: 'flex', gap: 8, marginTop: 20 }}><Btn variant="primary" onClick={save} loading={saving}>Save</Btn><Btn variant="ghost" onClick={() => setModal(null)}>Cancel</Btn></div>
        </Modal>
      )}
      {Dialog}

      {importModal && (
        <Modal title="Import Assets from CSV" onClose={closeImportModal}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {/* Drag-drop / click zone */}
            <div
              onDragOver={e => e.preventDefault()}
              onDrop={e => { e.preventDefault(); const f = e.dataTransfer.files[0]; if (f) handleImportFile(f); }}
              onClick={() => document.getElementById('csv-file-input').click()}
              style={{
                border: `2px dashed ${importFile ? T.green : T.border}`,
                borderRadius: 8, padding: '28px 16px', textAlign: 'center',
                cursor: 'pointer', background: T.surface,
                color: importFile ? T.green : T.muted,
                fontFamily: T.head, fontSize: 13, transition: 'border-color .15s',
              }}
            >
              {importFile
                ? `${importFile.name} — ${importRows} row${importRows !== 1 ? 's' : ''} detected`
                : 'Drop a CSV file here, or click to browse'
              }
              <input id="csv-file-input" type="file" accept=".csv,.txt" style={{ display: 'none' }}
                onChange={e => { const f = e.target.files?.[0]; if (f) handleImportFile(f); }} />
            </div>

            <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, lineHeight: 1.6 }}>
              Expected columns: <strong>asset_name</strong> (required), <strong>cpe_string</strong> (optional).
              A header row is auto-detected. One asset per line without headers is also fine.
            </div>

            <div>
              <Lbl>Import mode</Lbl>
              <div style={{ display: 'flex', gap: 8 }}>
                {[['merge', 'Merge — keep existing assets'], ['replace', 'Replace — clear all first']].map(([val, label]) => (
                  <button key={val} onClick={() => setImportMode(val)} style={{
                    background: importMode === val ? T.blueDim : T.surface,
                    color: importMode === val ? T.blue : T.muted,
                    border: `1px solid ${importMode === val ? T.blue + '66' : T.border}`,
                    borderRadius: 6, padding: '7px 14px',
                    fontFamily: T.mono, fontSize: 11, cursor: 'pointer',
                  }}>{label}</button>
                ))}
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', gap: 8, marginTop: 20 }}>
            <Btn variant="primary" onClick={() => submitImport(importModal)} loading={importing} disabled={!importFile || importRows === 0}>
              Import {importRows > 0 ? `${importRows} rows` : ''}
            </Btn>
            <Btn variant="ghost" onClick={closeImportModal}>Cancel</Btn>
          </div>
        </Modal>
      )}

      {loading ? <LoadingPage message="Loading clients…" /> : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          {(list || []).map(c => (
            <Card key={c.id}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 16 }}>
                <div style={{ display: 'flex', gap: 14, alignItems: 'center' }}>
                  <div style={{ width: 44, height: 44, background: T.surface, borderRadius: 10, display: 'flex', alignItems: 'center', justifyContent: 'center', fontFamily: T.head, fontWeight: 800, fontSize: 20, color: T.red }}>{c.name?.[0]}</div>
                  <div><div style={{ fontFamily: T.head, fontWeight: 700, fontSize: 15, color: T.text }}>{c.name}</div><div style={{ fontFamily: T.mono, fontSize: 11, color: T.muted }}>TO: {c.email}</div>{c.email_cc && <div style={{ fontFamily: T.mono, fontSize: 11, color: T.subtle }}>CC: {c.email_cc}</div>}{c.company && <div style={{ fontFamily: T.head, fontSize: 12, color: T.subtle }}>{c.company}</div>}</div>
                </div>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  {/* Auto-send badge / toggle */}
                  <button
                    onClick={() => isAdmin && toggleAutoSend(c)}
                    title={isAdmin ? (c.auto_send ? 'Auto-send ON — click to disable' : 'Auto-send OFF — click to enable') : (c.auto_send ? 'Auto-send enabled' : 'Auto-send disabled')}
                    style={{
                      background: c.auto_send ? '#0d2b1a' : T.surface,
                      color: c.auto_send ? T.green : T.muted,
                      border: `1px solid ${c.auto_send ? T.green + '66' : T.border}`,
                      borderRadius: 12, padding: '3px 10px',
                      fontFamily: T.mono, fontSize: 10, fontWeight: 700,
                      cursor: isAdmin ? 'pointer' : 'default',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    {c.auto_send ? '⚡ AUTO-SEND ON' : '○ AUTO-SEND OFF'}
                  </button>
                  {isAdmin && <><Btn sm onClick={() => openEdit(c)}>✎ Edit</Btn><Btn sm variant="danger" onClick={() => del(c)}>✕</Btn></>}
                </div>
              </div>

              <div style={{ borderTop: `1px solid ${T.border}`, paddingTop: 14 }}>
                <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, textTransform: 'uppercase', letterSpacing: '.1em', marginBottom: 10 }}>Asset Registry ({(c.assets || []).length} products)</div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 7, marginBottom: isAdmin ? 14 : 0 }}>
                  {(c.assets || []).map(a => (
                    <span key={a.id} style={{
                      background: a.excluded ? T.orangeDim : T.surface,
                      border: `1px solid ${a.excluded ? T.orange + '55' : T.border}`,
                      borderRadius: 6, padding: '4px 10px',
                      fontFamily: T.head, fontSize: 12,
                      color: a.excluded ? T.muted : T.subtle,
                      display: 'inline-flex', alignItems: 'center', gap: 8,
                      opacity: a.excluded ? 0.75 : 1,
                    }}>
                      {a.excluded
                        ? <span style={{ color: T.orange, fontSize: 10 }} title="Excluded from matching">⊘</span>
                        : a.has_embedding && <span style={{ color: T.teal, fontSize: 10 }}>⊕</span>
                      }
                      <span style={{ textDecoration: a.excluded ? 'line-through' : 'none' }}>{a.asset_name}</span>
                      {a.cpe_string && <span style={{ fontFamily: T.mono, fontSize: 9, color: T.muted }}>CPE</span>}
                      {isAdmin && <>
                        <button
                          onClick={() => toggleExcluded(c, a.id)}
                          title={a.excluded ? 'Re-include in matching' : 'Exclude from matching'}
                          style={{ background: 'none', border: 'none', color: a.excluded ? T.orange : T.muted, cursor: 'pointer', fontSize: 11, lineHeight: 1 }}
                        >{a.excluded ? '◎' : '⊘'}</button>
                        <button onClick={() => removeAsset(c, a.asset_name)} style={{ background: 'none', border: 'none', color: T.muted, cursor: 'pointer', fontSize: 11 }}>✕</button>
                      </>}
                    </span>
                  ))}
                  {!(c.assets || []).length && <span style={{ color: T.muted, fontSize: 12 }}>No assets — add products to enable CVE matching</span>}
                </div>

                {isAdmin && <>
                  <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr auto auto', gap: 8 }}>
                    <Inp value={assetInput[c.id] || ''} onChange={e => setAssetInput(v => ({ ...v, [c.id]: e.target.value }))} placeholder="Product name (e.g. FortiGate FortiOS 7.4)" onKeyDown={e => e.key === 'Enter' && addAsset(c)} />
                    <Inp value={assetCpe[c.id] || ''} onChange={e => setAssetCpe(v => ({ ...v, [c.id]: e.target.value }))} placeholder="CPE string (optional)" style={{ fontFamily: T.mono, fontSize: 11 }} />
                    <Btn variant="ghost" onClick={() => addAsset(c)} sm>+ Add</Btn>
                    <Btn variant="ghost" onClick={() => setImportModal(c.id)} sm title="Import from CSV">↑ CSV</Btn>
                  </div>
                  <div style={{ fontFamily: T.mono, fontSize: 9, color: T.muted, marginTop: 6 }}>Non-admin users can view assets only. They cannot add, edit, or delete assets.</div>
                </>}
              </div>
            </Card>
          ))}
          {!(list || []).length && <Empty icon="◈" message="No clients or assets matched your search." />}
        </div>
      )}
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
// CVE REMATCH MODAL
// ═══════════════════════════════════════════════════════════════════════════════

function CVERematchModal({ cve, clients, onClose, toast }) {
  const [mode, setMode] = useState('direct');
  const [selectedClientIds, setSelectedClientIds] = useState([]);
  const [selectedAssets, setSelectedAssets] = useState([]);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState(null);
  const [logs, setLogs] = useState(null);
  const [loadingLogs, setLoadingLogs] = useState(true);

  // single-client asset panel only appears when exactly one client is ticked
  const singleSelected = useMemo(
    () => selectedClientIds.length === 1 ? (clients || []).find(c => c.id === selectedClientIds[0]) : null,
    [clients, selectedClientIds],
  );

  const toggleClient = id => {
    setSelectedClientIds(prev => prev.includes(id) ? prev.filter(x => x !== id) : [...prev, id]);
    setSelectedAssets([]);
  };

  useEffect(() => {
    cvesAPI.rematchLogs(cve.id)
      .then(setLogs)
      .catch(() => setLogs([]))
      .finally(() => setLoadingLogs(false));
  }, [cve.id, result]);

  const toggleAsset = name => {
    setSelectedAssets(prev =>
      prev.includes(name) ? prev.filter(a => a !== name) : [...prev, name]
    );
  };

  const run = async () => {
    if (mode === 'direct' && selectedClientIds.length === 0) return toast('Select at least one client', 'error');
    setRunning(true);
    setResult(null);
    try {
      const payload = mode === 'direct'
        ? { client_ids: selectedClientIds, asset_names: selectedAssets.length ? selectedAssets : null }
        : { client_id: null, asset_names: null };
      const r = await cvesAPI.rematch(cve.id, payload);
      setResult(r);
      const created = r.alerts_created ?? 0;
      const skipped = r.alerts_skipped ?? 0;
      const msg = created > 0
        ? `${created} alert(s) created`
        : skipped > 0
          ? `${skipped} alert(s) already existed — nothing new created`
          : `No alerts created`;
      toast(msg, created > 0 ? 'success' : 'warn');
    } catch (e) {
      toast(e.message, 'error');
    } finally {
      setRunning(false);
    }
  };

  const modeTab = (val, label) => (
    <button
      onClick={() => { setMode(val); setSelectedClientIds([]); setSelectedAssets([]); setResult(null); }}
      style={{
        padding: '6px 16px', fontFamily: T.head, fontSize: 12, fontWeight: 600, cursor: 'pointer',
        border: 'none', borderBottom: mode === val ? `2px solid ${T.blue}` : '2px solid transparent',
        background: 'transparent', color: mode === val ? T.blue : T.muted,
      }}
    >{label}</button>
  );

  return (
    <Modal onClose={onClose} width={720}>
      {/* Header */}
      <div style={{ marginBottom: 18 }}>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 6 }}>
          <span style={{ fontFamily: T.mono, fontSize: 13, color: T.red, fontWeight: 700 }}>{cve.cve_ids}</span>
          <Badge sev={cve.severity} />
          {cve.is_kev && <Tag color={T.red}>KEV</Tag>}
        </div>
        <div style={{ fontFamily: T.head, fontSize: 14, fontWeight: 700, color: T.text, marginBottom: 4 }}>{cve.title}</div>
        <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted }}>
          Manually trigger CVE-to-asset matching and generate alerts for this existing CVE.
        </div>
      </div>

      {/* Mode tabs */}
      <div style={{ borderBottom: `1px solid ${T.border}`, marginBottom: 18, display: 'flex', gap: 0 }}>
        {modeTab('direct', 'Direct Client Alert')}
        {modeTab('engine', 'Full Matching Engine')}
      </div>

      {mode === 'direct' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {/* Client multi-select */}
          <div>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 6 }}>
              <Lbl>Customers / Tenants * {selectedClientIds.length > 0 && `(${selectedClientIds.length} selected)`}</Lbl>
              <div style={{ display: 'flex', gap: 10 }}>
                <button onClick={() => { setSelectedClientIds((clients || []).map(c => c.id)); setSelectedAssets([]); }}
                  style={{ background: 'none', border: 'none', color: T.blue, fontFamily: T.head, fontSize: 11, cursor: 'pointer', padding: 0 }}>
                  Select All
                </button>
                <button onClick={() => { setSelectedClientIds([]); setSelectedAssets([]); }}
                  style={{ background: 'none', border: 'none', color: T.muted, fontFamily: T.head, fontSize: 11, cursor: 'pointer', padding: 0 }}>
                  Clear
                </button>
              </div>
            </div>
            <div style={{ background: T.surface, border: `1px solid ${T.border}`, borderRadius: 8, padding: '8px 12px', maxHeight: 200, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 4 }}>
              {(clients || []).map(c => (
                <label key={c.id} style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', padding: '2px 0' }}>
                  <input
                    type="checkbox"
                    checked={selectedClientIds.includes(c.id)}
                    onChange={() => toggleClient(c.id)}
                    style={{ width: 14, height: 14, flexShrink: 0 }}
                  />
                  <span style={{ fontFamily: T.head, fontSize: 12, color: T.text }}>{c.name}</span>
                </label>
              ))}
            </div>
          </div>

          {/* Asset panel — only when exactly one client is ticked */}
          {singleSelected && (singleSelected.assets || []).filter(a => !a.excluded).length > 0 && (
            <div>
              <Lbl>Assets for {singleSelected.name} (optional — leave all unchecked to match without a specific asset)</Lbl>
              <div style={{ background: T.surface, border: `1px solid ${T.border}`, borderRadius: 8, padding: '10px 12px', maxHeight: 150, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 6 }}>
                {(singleSelected.assets || []).filter(a => !a.excluded).map(a => (
                  <label key={a.id} style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={selectedAssets.includes(a.asset_name)}
                      onChange={() => toggleAsset(a.asset_name)}
                      style={{ width: 14, height: 14 }}
                    />
                    <span style={{ fontFamily: T.head, fontSize: 12, color: T.text }}>{a.asset_name}</span>
                    {a.cpe_string && <span style={{ fontFamily: T.mono, fontSize: 9, color: T.muted }}>{a.cpe_string}</span>}
                  </label>
                ))}
              </div>
              {selectedAssets.length > 0 && (
                <div style={{ fontFamily: T.mono, fontSize: 10, color: T.blue, marginTop: 4 }}>
                  {selectedAssets.length} asset(s) selected
                </div>
              )}
            </div>
          )}
          {selectedClientIds.length > 1 && (
            <div style={{ fontFamily: T.mono, fontSize: 11, color: T.muted }}>
              Asset selection is available when a single client is selected.
            </div>
          )}
          {singleSelected && (singleSelected.assets || []).filter(a => !a.excluded).length === 0 && (
            <div style={{ fontFamily: T.mono, fontSize: 11, color: T.muted }}>This client has no active assets.</div>
          )}
        </div>
      )}

      {mode === 'engine' && (
        <div style={{ background: T.surface, borderRadius: 8, padding: '14px 16px', fontFamily: T.head, fontSize: 13, color: T.subtle, lineHeight: 1.7 }}>
          The full matching engine will run this CVE against <strong style={{ color: T.text }}>all clients and their assets</strong>.
          Clients that already have an alert for this CVE will be skipped automatically.
          This is equivalent to what happens automatically when a CVE is first ingested.
        </div>
      )}

      {/* Result */}
      {result && (
        <div style={{
          marginTop: 16, background: result.alerts_created > 0 ? '#0d2010' : T.surface,
          border: `1px solid ${result.alerts_created > 0 ? T.green + '44' : T.border}`,
          borderRadius: 8, padding: '12px 16px',
        }}>
          <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 8 }}>Result</div>
          <div style={{ display: 'flex', gap: 18, flexWrap: 'wrap', marginBottom: (result.per_client_results || []).length > 0 ? 10 : 0 }}>
            <KV label="Alerts Created" value={<span style={{ color: result.alerts_created > 0 ? T.green : T.muted, fontWeight: 700 }}>{result.alerts_created}</span>} />
            <KV label="Skipped" value={result.alerts_skipped} />
            <KV label="Mode" value={<Tag>{result.match_mode}</Tag>} />
          </div>
          {/* Per-client result rows */}
          {(result.per_client_results || []).length > 0 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              {result.per_client_results.map(r => (
                <div key={r.client_id} style={{ display: 'flex', alignItems: 'center', gap: 8, fontFamily: T.head, fontSize: 12 }}>
                  <span style={{ color: r.result === 'created' ? T.green : r.result === 'skipped' ? T.muted : T.red, fontWeight: 700, width: 12, textAlign: 'center' }}>
                    {r.result === 'created' ? '✓' : r.result === 'skipped' ? '—' : '✗'}
                  </span>
                  <span style={{ color: T.text, minWidth: 120 }}>{r.client_name || r.client_id}</span>
                  {r.reason && <span style={{ color: T.muted, fontSize: 11 }}>({r.reason})</span>}
                </div>
              ))}
            </div>
          )}
          {/* Fallback for full-engine mode (no per_client_results) */}
          {(result.per_client_results || []).length === 0 && (result.matched_clients || []).length > 0 && (
            <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
              {result.matched_clients.map(n => <Tag key={n} color={T.green}>{n}</Tag>)}
            </div>
          )}
        </div>
      )}

      {/* Buttons */}
      <div style={{ display: 'flex', gap: 8, marginTop: 20 }}>
        <Btn variant="primary" onClick={run} loading={running}>
          {mode === 'direct' ? 'Create Direct Alert' : 'Run Matching Engine'}
        </Btn>
        <Btn variant="ghost" onClick={onClose}>Close</Btn>
      </div>

      {/* Audit log */}
      <div style={{ marginTop: 24, paddingTop: 16, borderTop: `1px solid ${T.border}` }}>
        <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 10 }}>
          Audit Trail
        </div>
        {loadingLogs ? (
          <div style={{ fontFamily: T.mono, fontSize: 11, color: T.muted }}>Loading…</div>
        ) : (logs || []).length === 0 ? (
          <div style={{ fontFamily: T.mono, fontSize: 11, color: T.muted }}>No rematch operations recorded yet.</div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxHeight: 220, overflowY: 'auto' }}>
            {(logs || []).map(log => (
              <div key={log.id} style={{ background: T.surface, borderRadius: 6, padding: '8px 12px', border: `1px solid ${T.border}` }}>
                <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
                  <Tag color={log.match_mode === 'direct' ? T.blue : T.teal}>{log.match_mode}</Tag>
                  <span style={{ fontFamily: T.head, fontWeight: 600, fontSize: 12, color: T.text }}>
                    {log.alerts_created > 0 ? `${log.alerts_created} alert(s) created` : log.alerts_skipped > 0 ? 'Already existed' : 'No matches'}
                  </span>
                  <span style={{ flex: 1 }} />
                  <span style={{ fontFamily: T.mono, fontSize: 10, color: T.muted }}>
                    {log.triggered_by} · {fmt(log.triggered_at)}
                  </span>
                </div>
                {log.client_name && (
                  <div style={{ fontFamily: T.head, fontSize: 11, color: T.subtle, marginTop: 4 }}>
                    Client: {log.client_name}
                    {(log.asset_names || []).length > 0 && ` · Assets: ${log.asset_names.join(', ')}`}
                  </div>
                )}
                {(log.result_summary?.matched_clients || []).length > 0 && !log.client_name && (
                  <div style={{ fontFamily: T.head, fontSize: 11, color: T.subtle, marginTop: 4 }}>
                    Matched: {log.result_summary.matched_clients.join(', ')}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </Modal>
  );
}


// ═══════════════════════════════════════════════════════════════════════════════
// CVE FEED
// ═══════════════════════════════════════════════════════════════════════════════

export function Feed({ toast, isAdmin }) {
  const [sev, setSev] = useState('');
  const [search, setSearch] = useState('');
  const [kev, setKev] = useState(false);
  const [page, setPage] = useState(0);
  const [total, setTotal] = useState(null);
  const [showForm, setShowForm] = useState(false);
  const [f, setF] = useState(INIT_CVE);
  const [saving, setSaving] = useState(false);
  const [polling, setPolling] = useState('');
  const [expanded, setExpanded] = useState({});
  const [clients, setClients] = useState([]);
  const [backfilling, setBackfilling] = useState(false);
  const [rematchCve, setRematchCve] = useState(null);
  const { confirm, Dialog } = useConfirm();

  useEffect(() => setPage(0), [sev, search, kev]);
  useEffect(() => { clientsAPI.list().then(setClients).catch(() => setClients([])); }, []);

  const { data: list, reload, loading } = useAsync(() => cvesAPI.list({ severity: sev || undefined, search: search || undefined, is_kev: kev || undefined, limit: 50, offset: page * 50 }), [sev, search, kev, page]);
  useEffect(() => { cvesAPI.count({ severity: sev || undefined, search: search || undefined, is_kev: kev || undefined }).then(r => setTotal(r.total)).catch(() => setTotal(null)); }, [sev, search, kev]);

  const selectedClient = useMemo(() => clients.find(c => c.id === f.direct_client_id), [clients, f.direct_client_id]);

  const poll = async src => { setPolling(src); try { await cvesAPI.poll(src); toast(`Poll triggered for ${src}`, 'warn'); setTimeout(reload, 20000); } catch (e) { toast(e.message, 'error'); } finally { setTimeout(() => setPolling(''), 3000); } };

  const runBackfill = async () => {
    setBackfilling(true);
    try {
      const r = await systemAPI.backfillProducts();
      toast(`Backfill done — ${r.updated} CVEs updated, ${r.skipped} skipped (no data available)`, 'success');
      reload();
    } catch (e) { toast(e.message, 'error'); }
    finally { setBackfilling(false); }
  };

  const submit = async () => {
    if (!f.cve_ids || !f.title) return toast('CVE ID and title are required', 'error');
    setSaving(true);
    try {
      const r = await cvesAPI.create({
        cve_ids: f.cve_ids.trim(), title: f.title.trim(), vuln_type: f.vuln_type, severity: f.severity,
        cvss_score: f.cvss_score ? parseFloat(f.cvss_score) : null,
        affected_products: f.affected_products.split(',').map(s => s.trim()).filter(Boolean),
        cpe_strings: f.cpe_strings.split('\n').map(s => s.trim()).filter(Boolean),
        description: f.description,
        impact: f.impact.split('\n').map(s => s.trim()).filter(Boolean),
        attack_vector: f.attack_vector, remediation: f.remediation,
        refs: f.refs.split('\n').map(s => s.trim()).filter(Boolean),
        direct_client_id: f.direct_client_id || null,
        direct_asset_name: f.direct_asset_name || null,
      });
      toast(`CVE ingested — ${r.alerts_created} alert(s): ${(r.matched_clients || []).join(', ') || 'no matches'}`);
      setF(INIT_CVE); setShowForm(false); reload();
    } catch (e) { toast(e.message, 'error'); }
    finally { setSaving(false); }
  };

  const del = cve => confirm(`Delete ${cve.cve_ids}?`, async () => { try { await cvesAPI.delete(cve.id); reload(); toast('CVE deleted'); } catch (e) { toast(e.message, 'error'); } });
  const inp = (field, ph) => <Inp value={f[field]} onChange={e => setF(p => ({ ...p, [field]: e.target.value }))} placeholder={ph} />;
  const area = (field, ph, rows) => <Textarea value={f[field]} onChange={e => setF(p => ({ ...p, [field]: e.target.value }))} placeholder={ph} rows={rows} />;

  return (
    <div className="slide-in" style={{ padding: 32 }}>
      <SectionHead title="CVE Intelligence Feed" sub="Auto-ingested CVEs and manual CVE advisory creation." action={<><div style={{ display: 'flex', gap: 6 }}>{['nvd', 'cisa', 'rss', 'all'].map(src => <Btn key={src} sm variant="ghost" loading={polling === src} onClick={() => poll(src)}>⟳ {src.toUpperCase()}</Btn>)}{isAdmin && <Btn sm variant="ghost" loading={backfilling} onClick={runBackfill} title="Re-extract affected products from stored NVD raw data for CVEs that have empty product lists">↻ Backfill Products</Btn>}</div>{isAdmin && <Btn variant="primary" sm onClick={() => setShowForm(v => !v)}>+ Manual Ingest</Btn>}</>} />

      {isAdmin && showForm && <Card style={{ marginBottom: 22, borderColor: `${T.red}44` }}>
        <div style={{ fontFamily: T.head, fontWeight: 700, fontSize: 15, color: T.text, marginBottom: 18 }}>Manual CVE Entry</div>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 14, marginBottom: 14 }}>
          <div><Lbl>CVE ID *</Lbl>{inp('cve_ids', 'CVE-2026-XXXXX')}</div>
          <div><Lbl>Title *</Lbl>{inp('title', 'Product vulnerability title')}</div>
          <div><Lbl>Type</Lbl>{inp('vuln_type', 'Remote Code Execution')}</div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}><div><Lbl>Severity</Lbl><Sel value={f.severity} onChange={e => setF(p => ({ ...p, severity: e.target.value }))}>{['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(s => <option key={s}>{s}</option>)}</Sel></div><div><Lbl>CVSS</Lbl>{inp('cvss_score', '9.8')}</div></div>
          <div><Lbl>Affected Products</Lbl>{inp('affected_products', 'FortiOS, FortiGate')}</div>
          <div><Lbl>CPE Strings</Lbl>{area('cpe_strings', 'cpe:2.3:o:fortinet:fortios:*', 2)}</div>
          <div><Lbl>Attack Vector</Lbl>{inp('attack_vector', 'Remote (Unauthenticated)')}</div>
          <div><Lbl>Direct Client Alert (optional)</Lbl><Sel value={f.direct_client_id} onChange={e => setF(p => ({ ...p, direct_client_id: e.target.value, direct_asset_name: '' }))}><option value="">Run normal matching engine</option>{(clients || []).map(c => <option key={c.id} value={c.id}>{c.name}</option>)}</Sel></div>
          {f.direct_client_id && <div><Lbl>Direct Asset Name</Lbl><Sel value={f.direct_asset_name} onChange={e => setF(p => ({ ...p, direct_asset_name: e.target.value }))}><option value="">No specific asset selected</option>{(selectedClient?.assets || []).map(a => <option key={a.id} value={a.asset_name}>{a.asset_name}</option>)}</Sel></div>}
        </div>
        <div style={{ display: 'grid', gap: 14, marginBottom: 18 }}><div><Lbl>Description</Lbl>{area('description', 'Full vulnerability description...', 4)}</div><div><Lbl>Impact</Lbl>{area('impact', 'Impact point 1\nImpact point 2', 3)}</div><div><Lbl>Remediation</Lbl>{area('remediation', 'Apply vendor patches...', 2)}</div><div><Lbl>References</Lbl>{area('refs', 'https://...', 3)}</div></div>
        <div style={{ display: 'flex', gap: 8 }}><Btn variant="primary" onClick={submit} loading={saving}>{f.direct_client_id ? 'Create Direct Client Alert' : 'Submit & Match Clients'}</Btn><Btn variant="ghost" onClick={() => { setShowForm(false); setF(INIT_CVE); }}>Cancel</Btn></div>
      </Card>}

      <div style={{ display: 'flex', gap: 10, marginBottom: 18, alignItems: 'center', flexWrap: 'wrap' }}>
        <FilterTabs options={[{ key: '', label: 'All' }, { key: 'CRITICAL', label: 'Critical' }, { key: 'HIGH', label: 'High' }, { key: 'MEDIUM', label: 'Medium' }]} active={sev} onChange={setSev} />
        <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontFamily: T.head, fontSize: 12, color: T.subtle, cursor: 'pointer' }}><input type="checkbox" checked={kev} onChange={e => setKev(e.target.checked)} /> CISA KEV only</label>
        <Inp value={search} onChange={e => setSearch(e.target.value)} placeholder="Search CVE, product, or description…" style={{ flex: 1, maxWidth: 320 }} />
        <SmallMuted>{total !== null ? `${total} CVEs total` : `${(list || []).length} CVEs`}</SmallMuted>
      </div>

      {Dialog}
      {rematchCve && <CVERematchModal cve={rematchCve} clients={clients} toast={toast} onClose={() => setRematchCve(null)} />}
      {loading ? <LoadingPage message="Loading CVE feed…" /> : <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        {(list || []).map(c => {
          const isExp = expanded[c.id];
          return <Card key={c.id} glow={c.severity === 'CRITICAL' ? T.redGlow : undefined}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12 }}>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 7 }}><Badge sev={c.severity} /><Tag color={T.red}>{c.cve_ids}</Tag>{c.is_kev && <Tag color={T.red}>KEV</Tag>}{c.cvss_score && <Tag>CVSS {c.cvss_score}</Tag>}{c.epss_score && <Tag color={T.yellow}>EPSS {(c.epss_score * 100).toFixed(1)}%</Tag>}<Tag>{c.source}</Tag><AIScreenTag cve={c} /></div>
                <div style={{ fontFamily: T.head, fontWeight: 600, fontSize: 14, color: T.text, marginBottom: 6 }}>{c.title}</div>
                <div style={{ marginBottom: 8 }}><PriorityBar score={c.priority_score} /></div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5 }}>{(c.affected_products || []).slice(0, 6).map(p => <Tag key={p}>{p}</Tag>)}</div>
                {isExp && <div style={{ marginTop: 14, paddingTop: 14, borderTop: `1px solid ${T.border}` }}>{c.description && <div style={{ fontFamily: T.head, fontSize: 12, color: T.subtle, lineHeight: 1.65, marginBottom: 10 }}>{c.description}</div>}<div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>{c.attack_vector && <KV label="Attack Vector" value={c.attack_vector} />}{c.attack_complexity && <KV label="Complexity" value={c.attack_complexity} />}{c.epss_percentile && <KV label="EPSS Percentile" value={`${(c.epss_percentile * 100).toFixed(1)}th percentile`} />}</div><AIScreenMatches cve={c} />{(c.refs || []).slice(0, 10).map(r => <a key={r} href={r} target="_blank" rel="noreferrer" style={{ display: 'block', fontFamily: T.mono, fontSize: 10, color: T.blue, wordBreak: 'break-all', marginBottom: 3 }}>{r}</a>)}</div>}
              </div>
              <div style={{ display: 'flex', gap: 6, flexShrink: 0 }}>
                <Btn sm onClick={() => setExpanded(e => ({ ...e, [c.id]: !e[c.id] }))}>{isExp ? '▲' : 'Details'}</Btn>
                {isAdmin && <Btn sm variant="blue" onClick={() => setRematchCve(c)} title="Manually trigger matching and alert generation for this CVE">⟳ Trigger Match</Btn>}
                {isAdmin && <Btn sm variant="danger" onClick={() => del(c)}>Delete</Btn>}
              </div>
            </div>
          </Card>;
        })}
        {!(list || []).length && <Empty icon="◎" message="No CVEs found." />}
      </div>}

      <div style={{ display: 'flex', gap: 8, marginTop: 18, justifyContent: 'flex-end' }}><Btn sm disabled={page === 0} onClick={() => setPage(p => Math.max(0, p - 1))}>Previous</Btn><Tag>Page {page + 1}</Tag><Btn sm disabled={(list || []).length < 50} onClick={() => setPage(p => p + 1)}>Next</Btn></div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
// ALERTS
// ═══════════════════════════════════════════════════════════════════════════════

// ── CVE Detail Modal ───────────────────────────────────────────────────────────
function CVEDetailModal({ alert, onClose, toast, reload }) {
  const [working, setWorking] = useState(false);
  const [showOverride, setShowOverride] = useState(false);
  const cve = alert.cve || {};
  const verify = async () => { setWorking(true); try { const r = await alertsAPI.verify(alert.id); toast(`AI: ${r.verdict} — ${r.reason}`, r.verdict === 'MATCHED' ? 'success' : 'warn'); reload(); } catch (e) { toast(e.message, 'error'); } finally { setWorking(false); } };
  const approve = async () => { setWorking(true); try { await alertsAPI.approve(alert.id); toast('Approved — report queued'); reload(); onClose(); } catch (e) { toast(e.message, 'error'); } finally { setWorking(false); } };
  const reject = async () => { setWorking(true); try { await alertsAPI.reject(alert.id); toast('Rejected'); reload(); onClose(); } catch (e) { toast(e.message, 'error'); } finally { setWorking(false); } };
  const restore = async () => { setWorking(true); try { await alertsAPI.restore(alert.id); toast('Restored'); reload(); onClose(); } catch (e) { toast(e.message, 'error'); } finally { setWorking(false); } };

  return (
    <Modal onClose={onClose} width={900}>
      {cve.is_kev && (
        <div style={{ background: '#450a0a', border: `1px solid ${T.red}`, borderRadius: 8, padding: '10px 16px', marginBottom: 16, display: 'flex', alignItems: 'center', gap: 10 }}>
          <span style={{ fontSize: 16 }}>⚠</span>
          <span style={{ fontFamily: T.head, fontWeight: 700, color: T.red, fontSize: 13 }}>Actively Exploited — CISA Known Exploited Vulnerabilities (KEV)</span>
        </div>
      )}
      <div style={{ display: 'flex', gap: 24 }}>
        {/* Left column 40% */}
        <div style={{ width: '38%', flexShrink: 0 }}>
          <div style={{ fontFamily: T.mono, fontSize: 18, fontWeight: 700, color: T.red, marginBottom: 6 }}>{cve.cve_ids || '—'}</div>
          <div style={{ fontFamily: T.head, fontWeight: 700, fontSize: 14, color: T.text, lineHeight: 1.4, marginBottom: 14 }}>{cve.title || 'Untitled'}</div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginBottom: 14 }}>
            {cve.severity && <Badge sev={cve.severity} />}
            {cve.cvss_score && <CvssTag score={cve.cvss_score} />}
            {cve.epss_score && <EpssTag score={cve.epss_score} />}
            {cve.is_kev && <KevBadge />}
          </div>
          {cve.priority_score != null && (
            <div style={{ marginBottom: 16 }}>
              <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, marginBottom: 4, textTransform: 'uppercase' }}>Priority Score</div>
              <PriorityBar score={cve.priority_score} />
            </div>
          )}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {cve.source && <KV label="Source" value={<Tag>{cve.source}</Tag>} />}
            {cve.published_date && <KV label="Published" value={fmt(cve.published_date)} />}
            {(cve.affected_products || []).length > 0 && (
              <div>
                <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 6 }}>Affected Products</div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5 }}>
                  {(cve.affected_products || []).map(p => <Tag key={p}>{p}</Tag>)}
                </div>
              </div>
            )}
            {(cve.cpe_strings || []).length > 0 && (
              <div>
                <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 6 }}>CPE Strings ({cve.cpe_strings.length})</div>
                <div style={{ background: T.surface, borderRadius: 6, padding: 8, maxHeight: 100, overflowY: 'auto' }}>
                  {cve.cpe_strings.map(c => <div key={c} style={{ fontFamily: T.mono, fontSize: 9, color: T.muted, marginBottom: 3 }}>{c}</div>)}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Right column 60% */}
        <div style={{ flex: 1, minWidth: 0 }}>
          {cve.description && (
            <div style={{ marginBottom: 16 }}>
              <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 6 }}>Description</div>
              <div style={{ fontFamily: T.head, fontSize: 13, color: T.subtle, lineHeight: 1.7, maxHeight: 180, overflowY: 'auto', background: T.surface, borderRadius: 8, padding: 12 }}>{cve.description}</div>
            </div>
          )}
          {(cve.impact || []).length > 0 && (
            <div style={{ marginBottom: 16 }}>
              <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 6 }}>Impact</div>
              <div style={{ background: T.surface, borderRadius: 8, padding: 12 }}>
                {(Array.isArray(cve.impact) ? cve.impact : [cve.impact]).map((i, idx) => (
                  <div key={idx} style={{ fontFamily: T.head, fontSize: 13, color: T.subtle, lineHeight: 1.6, marginBottom: 4 }}>• {i}</div>
                ))}
              </div>
            </div>
          )}
          {cve.remediation && (
            <div style={{ marginBottom: 16 }}>
              <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 6 }}>Remediation</div>
              <div style={{ background: '#0d2010', border: `1px solid ${T.green}44`, borderRadius: 8, padding: 12, fontFamily: T.head, fontSize: 13, color: '#86efac', lineHeight: 1.6 }}>{cve.remediation}</div>
            </div>
          )}
          {(cve.refs || []).length > 0 && (
            <div>
              <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 6 }}>References</div>
              <div style={{ background: T.surface, borderRadius: 8, padding: 10, maxHeight: 120, overflowY: 'auto' }}>
                {cve.refs.map(r => <a key={r} href={r} target="_blank" rel="noreferrer" style={{ display: 'block', fontFamily: T.mono, fontSize: 10, color: T.blue, wordBreak: 'break-all', marginBottom: 4 }}>{r}</a>)}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Match info footer */}
      <div style={{ marginTop: 20, paddingTop: 20, borderTop: `1px solid ${T.border}` }}>
        <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 10 }}>Match Info — {alert.client?.name || 'Unknown Client'}</div>
        <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', marginBottom: 12 }}>
          <KV label="Client" value={<><div style={{ fontFamily: T.head, fontSize: 13, color: T.text, fontWeight: 600 }}>{alert.client?.name || '—'}</div><div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted }}>{alert.client?.email || ''}</div></>} />
          <KV label="Score" value={<><ScoreDot score={alert.match_score} /> {pct(alert.match_score)}</>} />
          <KV label="Method" value={<Tag color={alert.match_method === 'cpe' ? T.teal : '#7c3aed'}>{alert.match_method || '—'}</Tag>} />
        </div>
        {(alert.matched_assets || []).length > 0 && (
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5, marginBottom: 12 }}>
            {alert.matched_assets.map(a => <AssetTag key={a} name={a} />)}
          </div>
        )}
        {alert.ai_verdict && (
          <div style={{ marginBottom: 12 }}>
            <AIStatus alert={alert} />
            {alert.ai_recommended_action && <div style={{ fontFamily: T.head, fontSize: 12, color: T.muted, marginTop: 6 }}>Recommended: {alert.ai_recommended_action}</div>}
          </div>
        )}
        {alert.override_reason && (
          <div style={{ background: '#1c0a00', border: `1px solid ${T.orange}55`, borderRadius: 6, padding: '8px 12px', marginBottom: 12 }}>
            <div style={{ fontFamily: T.mono, fontSize: 10, color: T.orange, textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 4 }}>⚠ AI Verification Overridden</div>
            <div style={{ fontFamily: T.head, fontSize: 12, color: '#fdba74', lineHeight: 1.5 }}>
              <strong>By:</strong> {alert.overridden_by} · <strong>At:</strong> {fmt(alert.overridden_at)}
            </div>
            <div style={{ fontFamily: T.head, fontSize: 12, color: '#fdba74', marginTop: 4, lineHeight: 1.5 }}>
              <strong>Reason:</strong> {alert.override_reason}
            </div>
          </div>
        )}
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          {alert.status === 'pending' && (alert.match_score || 0) >= 0.8 && <Btn variant="blue" onClick={verify} loading={working}>AI Verify</Btn>}
          {alert.status === 'pending' && <><Btn variant="success" onClick={approve} loading={working}>Approve</Btn><Btn variant="danger" onClick={reject} loading={working}>Reject</Btn></>}
          {alert.status === 'pending' && !isVerdictPositive(alert.ai_verdict) && (
            <Btn variant="orange" onClick={() => setShowOverride(true)} loading={working}>Override &amp; Approve</Btn>
          )}
          {alert.status === 'rejected' && <Btn variant="orange" onClick={restore} loading={working}>Restore</Btn>}
          <Btn variant="ghost" onClick={onClose}>Close</Btn>
        </div>
      </div>
      {showOverride && <OverrideApproveModal alert={alert} onClose={() => setShowOverride(false)} toast={toast} reload={reload} />}
    </Modal>
  );
}

// ── AlertRow (list view) ───────────────────────────────────────────────────────
function AlertRow({ alert, toast, reload, selected, onToggle }) {
  const [working, setWorking] = useState(false);
  const [showModal, setShowModal] = useState(false);
  const [showOverride, setShowOverride] = useState(false);
  const cve = alert.cve || {};

  const verify = async () => { setWorking(true); try { const r = await alertsAPI.verify(alert.id); toast(`AI: ${r.verdict} — ${r.reason}`, r.verdict === 'MATCHED' ? 'success' : 'warn'); reload(); } catch (e) { toast(e.message, 'error'); } finally { setWorking(false); } };
  const approve = async () => { setWorking(true); try { await alertsAPI.approve(alert.id); toast('Alert approved — report queued'); reload(); } catch (e) { toast(e.message, 'error'); } finally { setWorking(false); } };
  const reject = async () => { setWorking(true); try { await alertsAPI.reject(alert.id); toast('Alert rejected'); reload(); } catch (e) { toast(e.message, 'error'); } finally { setWorking(false); } };
  const restore = async () => { setWorking(true); try { await alertsAPI.restore(alert.id); toast('Alert restored'); reload(); } catch (e) { toast(e.message, 'error'); } finally { setWorking(false); } };

  const score = Math.round(Math.min(1, Number(alert.match_score || 0)) * 100);

  return (
    <>
      {showModal && <CVEDetailModal alert={alert} onClose={() => setShowModal(false)} toast={toast} reload={reload} />}
      {showOverride && <OverrideApproveModal alert={alert} onClose={() => setShowOverride(false)} toast={toast} reload={reload} />}
      <Card style={{ transition: 'border-color .15s, background .15s', outline: selected ? `2px solid ${T.blue}` : 'none' }}
        onMouseEnter={e => { e.currentTarget.style.borderColor = '#2a3a55'; e.currentTarget.style.background = '#131f35'; }}
        onMouseLeave={e => { e.currentTarget.style.borderColor = T.border; e.currentTarget.style.background = T.card; }}
      >
        {/* TOP ROW */}
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 8 }}>
          {onToggle && (
            <input
              type="checkbox"
              checked={!!selected}
              onChange={e => { e.stopPropagation(); onToggle(alert.id); }}
              style={{ width: 15, height: 15, cursor: 'pointer', flexShrink: 0 }}
            />
          )}
          <StatusDot status={alert.status} pulse={alert.status === 'pending'} />
          <Badge sev={cve.severity} />
          <span style={{ fontFamily: T.mono, fontSize: 11, color: T.red, background: '#2d0a0a', border: `1px solid ${T.red}44`, borderRadius: 4, padding: '1px 7px' }}>{cve.cve_ids || '—'}</span>
          {cve.is_kev && <KevBadge />}
          <Tag>{alert.status}</Tag>
          <div style={{ flex: 1 }} />
          <div style={{ display: 'flex', gap: 6 }}>
            <Btn sm onClick={() => setShowModal(true)}>Details</Btn>
            {alert.status === 'pending' && (alert.match_score || 0) >= 0.8 && <Btn sm variant="blue" onClick={verify} loading={working}>AI Verify</Btn>}
            {alert.status === 'pending' && <><Btn sm variant="success" onClick={approve} loading={working}>Approve</Btn><Btn sm variant="danger" onClick={reject} loading={working}>Reject</Btn></>}
            {alert.status === 'pending' && !isVerdictPositive(alert.ai_verdict) && (
              <Btn sm variant="orange" onClick={() => setShowOverride(true)} loading={working}>Override</Btn>
            )}
            {alert.status === 'rejected' && <Btn sm variant="orange" onClick={restore} loading={working}>Restore</Btn>}
          </div>
        </div>

        {/* TITLE */}
        <div style={{ fontFamily: T.head, fontWeight: 700, color: T.text, fontSize: 14, marginBottom: 6, lineHeight: 1.4 }}>{cve.title || 'Untitled CVE'}</div>

        {/* META ROW */}
        <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, marginBottom: 8, display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
          <span style={{ color: T.subtle, fontWeight: 600 }}>{alert.client?.name || 'Unknown client'}</span>
          <span>·</span>
          <span style={{ color: alert.match_method === 'cpe' ? T.teal : '#a78bfa' }}>{alert.match_method || 'match'}</span>
          <ScoreDot score={alert.match_score} />
          <span>{score}%</span>
          <span>·</span>
          <span>{ago(alert.created_at)}</span>
        </div>

        {/* ASSETS */}
        {(alert.matched_assets || []).length > 0 && (
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5, marginBottom: 8 }}>
            {alert.matched_assets.map(a => <AssetTag key={a} name={a} />)}
          </div>
        )}

        {/* CVSS + EPSS + KEV row */}
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 8, alignItems: 'center' }}>
          {cve.cvss_score && <CvssTag score={cve.cvss_score} />}
          {cve.epss_score && <EpssTag score={cve.epss_score} />}
          {cve.priority_score != null && (
            <span style={{ fontFamily: T.mono, fontSize: 10, color: T.muted }}>Priority {Math.round(cve.priority_score)}</span>
          )}
        </div>

        {/* AI STATUS */}
        <AIStatus alert={alert} />
      </Card>
    </>
  );
}

// ── Grouped view sub-components ────────────────────────────────────────────────
function GroupClientCard({ alert, toast, reload }) {
  const [working, setWorking] = useState(false);
  const [showOverride, setShowOverride] = useState(false);
  const score = Math.round(Math.min(1, Number(alert.match_score || 0)) * 100);
  const methodColor = alert.match_method === 'cpe' ? T.teal : '#7c3aed';
  const decColor = alert.match_decision === 'confirmed_match' ? T.green
    : alert.match_decision === 'needs_review' ? T.yellow : T.muted;

  const doVerify = async () => { setWorking(true); try { const r = await alertsAPI.verify(alert.id); toast(`AI: ${r.verdict} — ${r.reason}`, r.verdict === 'MATCHED' ? 'success' : 'warn'); reload(); } catch (e) { toast(e.message, 'error'); } finally { setWorking(false); } };
  const doApprove = async () => { setWorking(true); try { await alertsAPI.approve(alert.id); toast('Approved — report queued'); reload(); } catch (e) { toast(e.message, 'error'); } finally { setWorking(false); } };
  const doReject = async () => { setWorking(true); try { await alertsAPI.reject(alert.id); toast('Rejected'); reload(); } catch (e) { toast(e.message, 'error'); } finally { setWorking(false); } };

  return (
    <div style={{ background: '#0d1520', border: `1px solid ${T.border}`, borderRadius: 8, padding: '12px 14px', transition: 'border-color .15s' }}
      onMouseEnter={e => e.currentTarget.style.borderColor = '#2a3a55'}
      onMouseLeave={e => e.currentTarget.style.borderColor = T.border}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12 }}>
        <div style={{ flex: 1, minWidth: 0 }}>
          {/* Client name + email */}
          <div style={{ fontFamily: T.head, fontWeight: 700, fontSize: 14, color: T.text }}>{alert.client_name || alert.client?.name || '—'}</div>
          {alert.client?.email && <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, marginBottom: 8 }}>{alert.client.email}</div>}

          {/* Matched assets */}
          {(alert.matched_assets || []).length > 0 && (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5, marginBottom: 8 }}>
              {alert.matched_assets.map(a => <AssetTag key={a} name={a} hasCpe={alert.match_method === 'cpe'} />)}
            </div>
          )}

          {/* Match info row */}
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center', marginBottom: 6 }}>
            <Tag color={methodColor}>{alert.match_method === 'cpe' ? 'CPE' : 'Semantic'}</Tag>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
              <ScoreDot score={alert.match_score} />
              <Tag>{score}%</Tag>
            </span>
            {alert.match_decision && <Tag color={decColor}>{alert.match_decision}</Tag>}
          </div>

          {/* AI verdict row */}
          {alert.ai_verdict && (
            <div style={{ marginTop: 4 }}>
              <AIStatus alert={alert} />
            </div>
          )}
          {/* Override audit row */}
          {alert.override_reason && (
            <div style={{ marginTop: 6, background: '#1c0a00', border: `1px solid ${T.orange}44`, borderRadius: 5, padding: '5px 9px' }}>
              <span style={{ fontFamily: T.mono, fontSize: 9, color: T.orange, textTransform: 'uppercase' }}>⚠ overridden by {alert.overridden_by}</span>
              <div style={{ fontFamily: T.head, fontSize: 11, color: '#fdba74', marginTop: 2 }}>{alert.override_reason}</div>
            </div>
          )}
        </div>

        {/* Actions */}
        <div style={{ display: 'flex', gap: 6, alignItems: 'flex-start', flexWrap: 'wrap', flexShrink: 0 }}>
          <Tag>{alert.status}</Tag>
          {alert.status === 'pending' && (alert.match_score || 0) >= 0.8 && (
            <Btn sm variant="blue" onClick={doVerify} loading={working}>AI Verify</Btn>
          )}
          {alert.status === 'pending' && (
            <>
              <Btn sm variant="success" onClick={doApprove} loading={working}>Approve</Btn>
              <Btn sm variant="danger" onClick={doReject} loading={working}>Reject</Btn>
            </>
          )}
          {alert.status === 'pending' && !isVerdictPositive(alert.ai_verdict) && (
            <Btn sm variant="orange" onClick={() => setShowOverride(true)} loading={working}>Override</Btn>
          )}
        </div>
      </div>
      {showOverride && <OverrideApproveModal alert={alert} onClose={() => setShowOverride(false)} toast={toast} reload={reload} />}
    </div>
  );
}

function GroupCard({ group, toast, reload, bulkApprove, bulkReject, defaultExpanded }) {
  const [open, setOpen] = useState(defaultExpanded);
  const pendingCount = group.counts?.pending || 0;
  const clientCount = (group.alerts || []).length;

  return (
    <Card glow={group.severity === 'CRITICAL' ? T.redGlow : undefined} style={{ padding: 0, overflow: 'hidden' }}>
      {/* CVE Group Header */}
      <div
        onClick={() => setOpen(v => !v)}
        style={{ display: 'flex', alignItems: 'flex-start', gap: 16, padding: '16px 20px', cursor: 'pointer', transition: 'background .12s' }}
        onMouseEnter={e => e.currentTarget.style.background = 'rgba(255,255,255,.02)'}
        onMouseLeave={e => e.currentTarget.style.background = 'transparent'}
      >
        {/* LEFT: badges + CVE ID */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, flexShrink: 0, minWidth: 170 }}>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
            <Badge sev={group.severity} />
            {group.is_kev && <KevBadge />}
          </div>
          <span style={{ fontFamily: T.mono, fontSize: 12, color: T.red, background: '#2d0a0a', border: `1px solid ${T.red}44`, borderRadius: 4, padding: '2px 8px', display: 'inline-block' }}>{group.cve_ids}</span>
          {group.cvss_score && <CvssTag score={group.cvss_score} />}
          {group.epss_score && <EpssTag score={group.epss_score} />}
          {group.priority_score != null && (
            <div style={{ paddingTop: 4 }}>
              <PriorityBar score={group.priority_score} />
            </div>
          )}
        </div>

        {/* MIDDLE: title + description */}
        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ fontFamily: T.head, fontWeight: 700, fontSize: 14, color: T.text, lineHeight: 1.4, marginBottom: 6,
            display: '-webkit-box', WebkitLineClamp: 2, WebkitBoxOrient: 'vertical', overflow: 'hidden' }}>
            {group.title}
          </div>
          {group.description && (
            <div style={{ fontFamily: T.head, fontSize: 12, color: T.muted, lineHeight: 1.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {group.description?.slice(0, 150)}{(group.description?.length || 0) > 150 ? '…' : ''}
            </div>
          )}
        </div>

        {/* RIGHT: counts + approve + chevron */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, alignItems: 'flex-end', flexShrink: 0 }}>
          <div style={{ display: 'flex', gap: 6 }}>
            {pendingCount > 0 && (
              <span style={{ background: T.orangeDim, color: T.orange, border: `1px solid ${T.orange}44`, borderRadius: 12, padding: '2px 10px', fontFamily: T.mono, fontSize: 10, fontWeight: 600 }}>{pendingCount} pending</span>
            )}
            <span style={{ background: T.blueDim, color: T.blue, border: `1px solid ${T.blue}44`, borderRadius: 12, padding: '2px 10px', fontFamily: T.mono, fontSize: 10, fontWeight: 600 }}>{clientCount} customers</span>
          </div>
          <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
            {pendingCount > 0 && (
              <>
                <Btn sm variant="success" onClick={e => { e.stopPropagation(); bulkApprove(group); }}>Approve All Pending</Btn>
                <Btn sm variant="danger" onClick={e => { e.stopPropagation(); bulkReject(group); }}>Reject All Pending</Btn>
              </>
            )}
            <span style={{ color: T.muted, fontSize: 14, transition: 'transform .2s', transform: open ? 'rotate(180deg)' : 'none', display: 'inline-block' }}>⌄</span>
          </div>
        </div>
      </div>

      {/* Expandable client cards */}
      {open && (
        <div className="expand-in" style={{ borderTop: `1px solid ${T.border}`, padding: '12px 20px', display: 'flex', flexDirection: 'column', gap: 8 }}>
          {(group.alerts || []).map(a => (
            <GroupClientCard key={a.id} alert={a} toast={toast} reload={reload} />
          ))}
          {!(group.alerts || []).length && (
            <div style={{ fontFamily: T.head, fontSize: 13, color: T.muted, textAlign: 'center', padding: '16px 0' }}>No clients matched this CVE.</div>
          )}
        </div>
      )}
    </Card>
  );
}

// ── Main Alerts component ──────────────────────────────────────────────────────
export function Alerts({ toast, onCountChange }) {
  const [mode, setMode] = useState('grouped');
  const [status, setStatus] = useState('pending');
  const [severity, setSeverity] = useState('');
  const [search, setSearch] = useState('');
  const [minScore, setMinScore] = useState('');
  const [kevOnly, setKevOnly] = useState(false);
  const [clientId, setClientId] = useState('');
  const [matchMethod, setMatchMethod] = useState('');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [sortBy, setSortBy] = useState('');
  const [sortDir, setSortDir] = useState('desc');
  const [clients, setClients] = useState([]);
  const [allExpanded, setAllExpanded] = useState(false);
  const [expandKey, setExpandKey] = useState(0);
  const [batchId, setBatchId] = useState('');
  const [batches, setBatches] = useState([]);
  const [dismissSeverity, setDismissSeverity] = useState('');
  const [dismissing, setDismissing] = useState(false);

  useEffect(() => { clientsAPI.list().then(setClients).catch(() => setClients([])); }, []);

  const params = {
    status: status || undefined,
    severity: severity || undefined,
    search: search || undefined,
    min_score: minScore ? Number(minScore) / 100 : undefined,
    kev_only: kevOnly || undefined,
    client_id: clientId || undefined,
    match_method: matchMethod || undefined,
    date_from: dateFrom || undefined,
    date_to: dateTo || undefined,
    sort_by: sortBy || undefined,
    sort_dir: sortDir || undefined,
    batch_id: batchId || undefined,
  };
  const { data: list, reload, loading } = useAsync(
    () => mode === 'grouped' ? alertsAPI.grouped(params) : alertsAPI.list({ ...params, limit: 300 }),
    [mode, status, severity, search, minScore, kevOnly, clientId, matchMethod, dateFrom, dateTo, sortBy, sortDir, batchId],
  );

  useEffect(() => {
    alertsAPI.batches().then(d => setBatches(Array.isArray(d) ? d : [])).catch(() => setBatches([]));
  }, [list]);

  useEffect(() => { alertsAPI.stats().then(s => onCountChange?.('alerts', s.pending || 0)).catch(() => {}); }, [list]);

  // ── Batch dismiss ──────────────────────────────────────────────────────────
  const bulkDismissBatch = async () => {
    if (!batchId) return;
    setDismissing(true);
    try {
      const r = await alertsAPI.bulkRejectBatch({
        batch_id: batchId,
        max_severity: dismissSeverity || undefined,
        notes: 'Batch dismissed from filter panel.',
      });
      toast(`${r.rejected} alerts rejected from batch${r.skipped ? ` (${r.skipped} skipped)` : ''}`, 'success');
      reload();
    } catch (e) { toast(e.message, 'error'); }
    finally { setDismissing(false); }
  };

  // ── Grouped bulk actions ───────────────────────────────────────────────────
  const bulkApprove = async group => {
    const ids = (group.alerts || []).filter(a => a.status === 'pending').map(a => a.id);
    if (!ids.length) return toast('No pending alerts in this group', 'warn');
    try {
      const r = await alertsAPI.bulkApprove({ alert_ids: ids, notes: 'Bulk approved from grouped CVE view.' });
      const msg = r.skipped > 0
        ? `${r.approved} approved, ${r.skipped} skipped (guardrails: score/AI-verify required)`
        : `${r.approved} alerts approved — reports queued`;
      toast(msg, r.skipped > 0 ? 'warn' : 'success');
      reload();
    } catch (e) { toast(e.message, 'error'); }
  };

  const bulkReject = async group => {
    const ids = (group.alerts || []).filter(a => a.status === 'pending').map(a => a.id);
    if (!ids.length) return toast('No pending alerts in this group', 'warn');
    try {
      const r = await alertsAPI.bulkReject({ alert_ids: ids, notes: 'Bulk rejected from grouped CVE view.' });
      toast(`${r.rejected} alerts rejected`);
      reload();
    } catch (e) { toast(e.message, 'error'); }
  };

  // ── List mode multi-select ─────────────────────────────────────────────────
  const [selectedIds, setSelectedIds] = useState(new Set());

  const toggleSelect = id => setSelectedIds(prev => {
    const next = new Set(prev);
    if (next.has(id)) next.delete(id); else next.add(id);
    return next;
  });

  const selectAll = () => setSelectedIds(new Set((list || []).map(a => a.id)));
  const clearSelection = () => setSelectedIds(new Set());

  const bulkApproveSelected = async () => {
    const ids = [...selectedIds];
    if (!ids.length) return;
    try {
      const r = await alertsAPI.bulkApprove({ alert_ids: ids });
      const msg = r.skipped > 0
        ? `${r.approved} approved, ${r.skipped} skipped (score < 95% or AI-verify required)`
        : `${r.approved} approved — reports queued`;
      toast(msg, r.skipped > 0 ? 'warn' : 'success');
      clearSelection(); reload();
    } catch (e) { toast(e.message, 'error'); }
  };

  const bulkRejectSelected = async () => {
    const ids = [...selectedIds];
    if (!ids.length) return;
    try {
      const r = await alertsAPI.bulkReject({ alert_ids: ids });
      toast(`${r.rejected} alerts rejected`);
      clearSelection(); reload();
    } catch (e) { toast(e.message, 'error'); }
  };

  const bulkVerifySelected = async () => {
    const ids = [...selectedIds].slice(0, 10);
    if (!ids.length) return;
    try {
      const r = await alertsAPI.bulkVerify({ alert_ids: ids });
      const verdicts = (r.results || []).reduce((acc, x) => { acc[x.verdict] = (acc[x.verdict] || 0) + 1; return acc; }, {});
      const summary = Object.entries(verdicts).map(([v, n]) => `${n} ${v}`).join(', ');
      toast(`${r.verified} verified: ${summary || 'done'}`, 'success');
      clearSelection(); reload();
    } catch (e) { toast(e.message, 'error'); }
  };

  const activeFilters = [status, severity, search, minScore ? `${minScore}%` : '', kevOnly ? 'KEV' : '', clientId, matchMethod, dateFrom, dateTo, batchId].filter(Boolean).length;
  const clearFilters = () => { setStatus('pending'); setSeverity(''); setSearch(''); setMinScore(''); setKevOnly(false); setClientId(''); setMatchMethod(''); setDateFrom(''); setDateTo(''); setSortBy(''); setSortDir('desc'); setBatchId(''); setDismissSeverity(''); };

  const resultCount = Array.isArray(list) ? list.length : 0;

  const toggleExpandAll = () => {
    setAllExpanded(v => !v);
    setExpandKey(k => k + 1);
  };

  return (
    <div className="slide-in" style={{ padding: 32 }}>
      <SectionHead
        title="Alert Queue"
        sub="Search, verify, approve, reject, and group alerts by CVE."
        action={
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            {mode === 'grouped' && (
              <Btn sm variant="ghost" onClick={toggleExpandAll}>
                {allExpanded ? 'Collapse All' : 'Expand All'}
              </Btn>
            )}
            <Btn sm variant={mode === 'grouped' ? 'primary' : 'ghost'} onClick={() => setMode('grouped')}>Grouped</Btn>
            <Btn sm variant={mode === 'list' ? 'primary' : 'ghost'} onClick={() => setMode('list')}>List</Btn>
          </div>
        }
      />

      {/* Filter bar */}
      <Card style={{ marginBottom: 18, padding: 14 }}>
        {/* Row 1: search, status, severity, score, KEV, badges */}
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap', marginBottom: 10 }}>
          <div style={{ flex: 1, minWidth: 200, position: 'relative' }}>
            <span style={{ position: 'absolute', left: 10, top: '50%', transform: 'translateY(-50%)', color: T.muted, fontSize: 13, pointerEvents: 'none' }}>⌕</span>
            <Inp value={search} onChange={e => setSearch(e.target.value)} placeholder="Search CVE, client, asset, notes…" style={{ paddingLeft: 30 }} />
          </div>

          <Sel value={status} onChange={e => setStatus(e.target.value)} style={{ width: 140 }}>
            <option value="">All status</option>
            <option value="pending">Pending</option>
            <option value="approved">Approved</option>
            <option value="rejected">Rejected</option>
          </Sel>

          <Sel value={severity} onChange={e => setSeverity(e.target.value)} style={{ width: 140 }}>
            {sevOptions.map(s => <option key={s} value={s}>{s || 'All severity'}</option>)}
          </Sel>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <Inp
              value={minScore}
              onChange={e => setMinScore(e.target.value.replace(/[^\d]/g, ''))}
              placeholder="Min score"
              style={{ width: 90 }}
            />
            {minScore && <span style={{ fontFamily: T.mono, fontSize: 11, color: T.subtle, whiteSpace: 'nowrap' }}>Min {minScore}%</span>}
          </div>

          <button onClick={() => setKevOnly(v => !v)} style={{
            background: kevOnly ? T.red : T.surface,
            color: kevOnly ? '#fff' : T.muted,
            border: `1px solid ${kevOnly ? T.red : T.border}`,
            borderRadius: 20, padding: '6px 14px',
            fontFamily: T.mono, fontSize: 11, fontWeight: 700,
            cursor: 'pointer', transition: 'all .12s',
            display: 'flex', alignItems: 'center', gap: 5, whiteSpace: 'nowrap',
          }}>
            🔴 KEV
          </button>

          {activeFilters > 0 && (
            <span style={{ background: T.blueDim, color: T.blue, border: `1px solid ${T.blue}44`, borderRadius: 12, padding: '2px 9px', fontFamily: T.mono, fontSize: 10, whiteSpace: 'nowrap' }}>
              {activeFilters} filter{activeFilters > 1 ? 's' : ''} active
            </span>
          )}
          {activeFilters > 0 && (
            <Btn sm variant="ghost" onClick={clearFilters}>✕ Clear</Btn>
          )}
          <span style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, whiteSpace: 'nowrap', marginLeft: 'auto' }}>
            Showing {resultCount} {mode === 'grouped' ? 'CVE groups' : 'alerts'}
          </span>
        </div>

        {/* Row 2: client, method, date range, sort */}
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap', borderTop: `1px solid ${T.border}`, paddingTop: 10 }}>
          <Sel value={clientId} onChange={e => setClientId(e.target.value)} style={{ width: 180 }}>
            <option value="">All clients</option>
            {clients.map(c => <option key={c.id} value={c.id}>{c.name}</option>)}
          </Sel>

          <Sel value={matchMethod} onChange={e => setMatchMethod(e.target.value)} style={{ width: 140 }}>
            <option value="">All methods</option>
            <option value="cpe">CPE</option>
            <option value="semantic">Semantic</option>
          </Sel>

          <Sel value={batchId} onChange={e => setBatchId(e.target.value)} style={{ width: 220 }}>
            <option value="">All batches</option>
            {batches.map(b => (
              <option key={b.batch_id} value={b.batch_id}>
                {b.batch_label || b.batch_id.slice(0, 8)} ({b.pending}/{b.total})
              </option>
            ))}
          </Sel>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <span style={{ fontFamily: T.mono, fontSize: 11, color: T.muted, whiteSpace: 'nowrap' }}>From</span>
            <input
              type="date"
              value={dateFrom}
              onChange={e => setDateFrom(e.target.value)}
              style={{ fontFamily: T.mono, fontSize: 12, background: T.surface, color: T.text, border: `1px solid ${T.border}`, borderRadius: 6, padding: '6px 10px', outline: 'none' }}
            />
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <span style={{ fontFamily: T.mono, fontSize: 11, color: T.muted, whiteSpace: 'nowrap' }}>To</span>
            <input
              type="date"
              value={dateTo}
              onChange={e => setDateTo(e.target.value)}
              style={{ fontFamily: T.mono, fontSize: 12, background: T.surface, color: T.text, border: `1px solid ${T.border}`, borderRadius: 6, padding: '6px 10px', outline: 'none' }}
            />
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginLeft: 'auto' }}>
            <span style={{ fontFamily: T.mono, fontSize: 11, color: T.muted, whiteSpace: 'nowrap' }}>Sort</span>
            <Sel value={sortBy} onChange={e => setSortBy(e.target.value)} style={{ width: 140 }}>
              <option value="">Default</option>
              <option value="severity">Severity</option>
              <option value="date">Date</option>
              <option value="cvss">CVSS Score</option>
              {mode === 'grouped' && <option value="pending">Pending count</option>}
              {mode === 'list' && <option value="match_score">Match Score</option>}
              {mode === 'list' && <option value="client_name">Client Name</option>}
            </Sel>
            <button
              onClick={() => setSortDir(d => d === 'asc' ? 'desc' : 'asc')}
              title={sortDir === 'asc' ? 'Ascending — click to switch' : 'Descending — click to switch'}
              style={{
                background: T.surface, color: T.text, border: `1px solid ${T.border}`,
                borderRadius: 6, padding: '6px 10px', cursor: 'pointer',
                fontFamily: T.mono, fontSize: 13, lineHeight: 1,
              }}
            >
              {sortDir === 'asc' ? '↑' : '↓'}
            </button>
          </div>
        </div>

        {/* Row 3: batch dismiss panel — visible only when a batch is selected */}
        {batchId && (
          <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap', borderTop: `1px solid ${T.border}`, paddingTop: 10, marginTop: 2 }}>
            <span style={{ fontFamily: T.mono, fontSize: 11, color: T.orange, whiteSpace: 'nowrap', fontWeight: 700 }}>Dismiss batch</span>
            <Sel value={dismissSeverity} onChange={e => setDismissSeverity(e.target.value)} style={{ width: 180 }}>
              <option value="">All pending</option>
              <option value="LOW">LOW and below</option>
              <option value="MEDIUM">MEDIUM and below</option>
              <option value="HIGH">HIGH and below</option>
              <option value="CRITICAL">CRITICAL (all)</option>
            </Sel>
            <Btn sm variant="danger" onClick={bulkDismissBatch} disabled={dismissing}>
              {dismissing ? 'Dismissing…' : 'Reject pending'}
            </Btn>
            <span style={{ fontFamily: T.mono, fontSize: 10, color: T.muted }}>
              Rejects all pending alerts in this batch up to the selected severity.
            </span>
          </div>
        )}
      </Card>

      {loading ? (
        <div style={{ display: 'flex', flexDirection: 'column' }}>
          <SkeletonCard /><SkeletonCard /><SkeletonCard /><SkeletonCard />
        </div>
      ) : mode === 'grouped' ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {(list || []).map(group => (
            <GroupCard key={`${group.cve_id}-${expandKey}`} group={group} toast={toast} reload={reload} bulkApprove={bulkApprove} bulkReject={bulkReject} defaultExpanded={allExpanded} />
          ))}
          {!(list || []).length && (
            status === 'pending'
              ? <Empty icon="🎉" message="No pending alerts — great job!" />
              : <Empty icon="◎" message="No results match your search." />
          )}
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {/* Multi-select toolbar */}
          {selectedIds.size > 0 && (
            <div style={{
              position: 'sticky', top: 8, zIndex: 20,
              background: T.card, border: `1px solid ${T.blue}`,
              borderRadius: 8, padding: '10px 16px',
              display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap',
              boxShadow: `0 0 12px ${T.blue}33`,
            }}>
              <span style={{ fontFamily: T.mono, fontSize: 12, color: T.blue, fontWeight: 700 }}>
                {selectedIds.size} selected
              </span>
              <div style={{ width: 1, height: 16, background: T.border }} />
              <Btn sm variant="success" onClick={bulkApproveSelected}>Approve</Btn>
              <Btn sm variant="danger" onClick={bulkRejectSelected}>Reject</Btn>
              <Btn sm variant="blue" onClick={bulkVerifySelected}>AI Verify</Btn>
              <div style={{ flex: 1 }} />
              <Btn sm variant="ghost" onClick={selectAll}>Select All</Btn>
              <Btn sm variant="ghost" onClick={clearSelection}>✕ Clear</Btn>
            </div>
          )}
          {/* Select-all row when nothing selected */}
          {selectedIds.size === 0 && (list || []).length > 0 && (
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '2px 4px' }}>
              <input type="checkbox" onChange={selectAll} style={{ width: 15, height: 15, cursor: 'pointer' }} title="Select all" />
              <span style={{ fontFamily: T.mono, fontSize: 11, color: T.muted }}>Select all {(list || []).length}</span>
            </div>
          )}
          {(list || []).map(a => (
            <AlertRow key={a.id} alert={a} toast={toast} reload={reload}
              selected={selectedIds.has(a.id)} onToggle={toggleSelect} />
          ))}
          {!(list || []).length && (
            status === 'pending'
              ? <Empty icon="🎉" message="No pending alerts — great job!" />
              : <Empty icon="◎" message="No results match your search." />
          )}
        </div>
      )}
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
// REPORTS
// ═══════════════════════════════════════════════════════════════════════════════

export function Reports({ toast }) {
  const [status, setStatus] = useState('');
  const [search, setSearch] = useState('');
  const [clientId, setClientId] = useState('');
  const [cveIds, setCveIds] = useState('');
  const [asset, setAsset] = useState('');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [clients, setClients] = useState([]);
  const [preview, setPreview] = useState(null);

  useEffect(() => { clientsAPI.list().then(setClients).catch(() => setClients([])); }, []);

  const { data: list, reload, loading } = useAsync(
    () =>
      reportsAPI.list({
        status: status || undefined,
        search: search || undefined,
        client_id: clientId || undefined,
        cve_ids: cveIds || undefined,
        asset: asset || undefined,
        date_from: dateFrom || undefined,
        date_to: dateTo || undefined,
      }),
    [status, search, clientId, cveIds, asset, dateFrom, dateTo]
  );

  const activeFilters = [status, search, clientId, cveIds, asset, dateFrom, dateTo].filter(Boolean).length;
  const clearFilters = () => { setStatus(''); setSearch(''); setClientId(''); setCveIds(''); setAsset(''); setDateFrom(''); setDateTo(''); };

  const send = async id => {
    try {
      await reportsAPI.send(id);
      toast('Report sent');
      reload();
    } catch (e) {
      toast(e.message, 'error');
    }
  };

  const regen = async id => {
    try {
      await reportsAPI.regenerate(id);
      toast('Report regeneration queued', 'warn');
      setTimeout(reload, 5000);
    } catch (e) {
      toast(e.message, 'error');
    }
  };

  const download = async id => {
    try {
      await reportsAPI.downloadFile(id);
    } catch (e) {
      toast(e.message, 'error');
    }
  };

  return (
    <div className="slide-in" style={{ padding: 32 }}>
      <SectionHead
        title="Reports"
        sub="Generated CTI advisory documents."
      />

      {preview && (
        <Modal
          title="Report Preview"
          onClose={() => setPreview(null)}
          width={780}
        >
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 14 }}>
            <span
              style={{
                background: T.surface,
                border: `1px solid ${T.border}`,
                borderRadius: 5,
                padding: '2px 8px',
                fontFamily: T.mono,
                fontSize: 10,
                color: T.subtle,
              }}
            >
              {preview.alert_number}
            </span>

            <span
              style={{
                background: T.surface,
                border: `1px solid ${T.border}`,
                borderRadius: 5,
                padding: '2px 8px',
                fontFamily: T.mono,
                fontSize: 10,
                color: T.subtle,
                textTransform: 'uppercase',
              }}
            >
              {preview.status}
            </span>

            <span
              style={{
                background: T.surface,
                border: `1px solid ${T.border}`,
                borderRadius: 5,
                padding: '2px 8px',
                fontFamily: T.mono,
                fontSize: 10,
                color: T.subtle,
              }}
            >
              {preview.client?.name || 'Unknown client'}
            </span>

            {preview.cve?.severity && <Badge sev={preview.cve.severity} />}
          </div>

          <div
            style={{
              fontFamily: T.head,
              fontSize: 18,
              fontWeight: 700,
              color: T.text,
              marginBottom: 14,
              lineHeight: 1.35,
            }}
          >
            {preview.report_data?.title || preview.cve?.title || 'Security Advisory'}
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
            <KV label="CVE" value={preview.cve?.cve_ids || '—'} wide />
            <KV label="Client" value={preview.client?.name || '—'} wide />
            <KV label="Generated" value={fmt(preview.generated_at)} wide />
            <KV label="Sent" value={preview.sent_at ? fmt(preview.sent_at) : 'Not sent'} wide />
          </div>

          <div style={{ marginTop: 16 }}>
            <Lbl>Description</Lbl>
            <div
              style={{
                fontFamily: T.head,
                color: T.subtle,
                fontSize: 13,
                lineHeight: 1.7,
                background: T.surface,
                border: `1px solid ${T.border}`,
                borderRadius: 8,
                padding: 12,
                whiteSpace: 'pre-wrap',
              }}
            >
              {preview.report_data?.description ||
                preview.cve?.description ||
                'No description available.'}
            </div>
          </div>

          <div style={{ marginTop: 16 }}>
            <Lbl>Impact</Lbl>
            <div
              style={{
                fontFamily: T.head,
                color: T.subtle,
                fontSize: 13,
                lineHeight: 1.7,
                background: T.surface,
                border: `1px solid ${T.border}`,
                borderRadius: 8,
                padding: 12,
                whiteSpace: 'pre-wrap',
              }}
            >
              {Array.isArray(preview.report_data?.impact)
                ? preview.report_data.impact.map((i, idx) => (
                    <div key={idx}>• {i}</div>
                  ))
                : preview.report_data?.impact ||
                  preview.cve?.impact ||
                  'No impact details available.'}
            </div>
          </div>

          <div style={{ marginTop: 16 }}>
            <Lbl>Remediation</Lbl>
            <div
              style={{
                fontFamily: T.head,
                color: T.subtle,
                fontSize: 13,
                lineHeight: 1.7,
                background: T.surface,
                border: `1px solid ${T.border}`,
                borderRadius: 8,
                padding: 12,
                whiteSpace: 'pre-wrap',
              }}
            >
              {preview.report_data?.remediation ||
                preview.cve?.remediation ||
                'No remediation available.'}
            </div>
          </div>

          {(preview.report_data?.references || preview.cve?.refs || []).length > 0 && (
            <div style={{ marginTop: 16 }}>
              <Lbl>References</Lbl>
              <div
                style={{
                  background: T.surface,
                  border: `1px solid ${T.border}`,
                  borderRadius: 8,
                  padding: 12,
                }}
              >
                {(preview.report_data?.references || preview.cve?.refs || []).map((ref, idx) => (
                  <a
                    key={idx}
                    href={ref}
                    target="_blank"
                    rel="noreferrer"
                    style={{
                      display: 'block',
                      fontFamily: T.mono,
                      fontSize: 10,
                      color: T.blue,
                      wordBreak: 'break-all',
                      marginBottom: 5,
                    }}
                  >
                    {ref}
                  </a>
                ))}
              </div>
            </div>
          )}

          <div style={{ display: 'flex', gap: 8, marginTop: 22 }}>
            <Btn
              variant="blue"
              onClick={() => download(preview.id)}
            >
              Download DOCX
            </Btn>

            <Btn
              variant="ghost"
              onClick={() => regen(preview.id)}
            >
              Regenerate
            </Btn>

            {preview.status !== 'sent' && (
              <Btn
                variant="success"
                onClick={() => send(preview.id)}
              >
                Send
              </Btn>
            )}

            <Btn
              variant="ghost"
              onClick={() => setPreview(null)}
            >
              Close
            </Btn>
          </div>
        </Modal>
      )}

      <Card style={{ marginBottom: 18, padding: 14 }}>
        {/* Row 1: search + status + badges */}
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap', marginBottom: 10 }}>
          <div style={{ flex: 1, minWidth: 200, position: 'relative' }}>
            <span style={{ position: 'absolute', left: 10, top: '50%', transform: 'translateY(-50%)', color: T.muted, fontSize: 13, pointerEvents: 'none' }}>⌕</span>
            <Inp value={search} onChange={e => setSearch(e.target.value)} placeholder="Search report #, CVE, title, or client…" style={{ paddingLeft: 30 }} />
          </div>
          <Sel value={status} onChange={e => setStatus(e.target.value)} style={{ width: 150 }}>
            <option value="">All status</option>
            <option value="draft">Draft</option>
            <option value="sent">Sent</option>
          </Sel>
          {activeFilters > 0 && (
            <span style={{ background: T.blueDim, color: T.blue, border: `1px solid ${T.blue}44`, borderRadius: 12, padding: '2px 9px', fontFamily: T.mono, fontSize: 10, whiteSpace: 'nowrap' }}>
              {activeFilters} filter{activeFilters > 1 ? 's' : ''} active
            </span>
          )}
          {activeFilters > 0 && <Btn sm variant="ghost" onClick={clearFilters}>✕ Clear</Btn>}
          <span style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, whiteSpace: 'nowrap', marginLeft: 'auto' }}>
            {(list || []).length} reports
          </span>
        </div>

        {/* Row 2: client, CVE ID, asset, date range */}
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap', borderTop: `1px solid ${T.border}`, paddingTop: 10 }}>
          <Sel value={clientId} onChange={e => setClientId(e.target.value)} style={{ width: 180 }}>
            <option value="">All clients</option>
            {clients.map(c => <option key={c.id} value={c.id}>{c.name}</option>)}
          </Sel>

          <Inp value={cveIds} onChange={e => setCveIds(e.target.value)} placeholder="CVE-ID filter…" style={{ width: 160, fontFamily: T.mono, fontSize: 11 }} />

          <Inp value={asset} onChange={e => setAsset(e.target.value)} placeholder="Asset name filter…" style={{ width: 180 }} />

          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <span style={{ fontFamily: T.mono, fontSize: 11, color: T.muted, whiteSpace: 'nowrap' }}>From</span>
            <input type="date" value={dateFrom} onChange={e => setDateFrom(e.target.value)}
              style={{ fontFamily: T.mono, fontSize: 12, background: T.surface, color: T.fg, border: `1px solid ${T.border}`, borderRadius: 6, padding: '6px 10px', outline: 'none' }} />
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <span style={{ fontFamily: T.mono, fontSize: 11, color: T.muted, whiteSpace: 'nowrap' }}>To</span>
            <input type="date" value={dateTo} onChange={e => setDateTo(e.target.value)}
              style={{ fontFamily: T.mono, fontSize: 12, background: T.surface, color: T.fg, border: `1px solid ${T.border}`, borderRadius: 6, padding: '6px 10px', outline: 'none' }} />
          </div>
        </div>
      </Card>

      {loading ? (
        <LoadingPage message="Loading reports…" />
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {(list || []).map(r => (
            <Card key={r.id}>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: 16 }}>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 6 }}>
                    <span
                      style={{
                        background: T.surface,
                        border: `1px solid ${T.border}`,
                        borderRadius: 5,
                        padding: '2px 8px',
                        fontFamily: T.mono,
                        fontSize: 10,
                        color: T.subtle,
                      }}
                    >
                      {r.alert_number}
                    </span>

                    <span
                      style={{
                        background: T.surface,
                        border: `1px solid ${T.border}`,
                        borderRadius: 5,
                        padding: '2px 8px',
                        fontFamily: T.mono,
                        fontSize: 10,
                        color: T.subtle,
                        textTransform: 'uppercase',
                      }}
                    >
                      {r.status}
                    </span>

                    <span
                      style={{
                        background: T.surface,
                        border: `1px solid ${T.border}`,
                        borderRadius: 5,
                        padding: '2px 8px',
                        fontFamily: T.mono,
                        fontSize: 10,
                        color: T.subtle,
                      }}
                    >
                      {r.client?.name || 'Unknown client'}
                    </span>

                    {r.cve?.severity && <Badge sev={r.cve.severity} />}
                  </div>

                  <div
                    style={{
                      fontFamily: T.head,
                      color: T.text,
                      fontWeight: 700,
                      fontSize: 14,
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    {r.report_data?.title || r.cve?.title || 'Security Advisory'}
                  </div>

                  <div
                    style={{
                      fontFamily: T.mono,
                      fontSize: 10,
                      color: T.muted,
                      marginTop: 5,
                    }}
                  >
                    {r.cve?.cve_ids || 'No CVE'} · Generated {fmt(r.generated_at)}
                    {r.sent_at ? ` · Sent ${fmt(r.sent_at)}` : ''}
                  </div>
                </div>

                <div style={{ display: 'flex', gap: 6, alignItems: 'flex-start', flexWrap: 'wrap' }}>
                  <Btn
                    sm
                    onClick={() => setPreview(r)}
                  >
                    Preview
                  </Btn>

                  <Btn
                    sm
                    variant="blue"
                    onClick={() => download(r.id)}
                  >
                    Download DOCX
                  </Btn>

                  <Btn
                    sm
                    onClick={() => regen(r.id)}
                  >
                    Regenerate
                  </Btn>

                  {r.status !== 'sent' && (
                    <Btn
                      sm
                      variant="success"
                      onClick={() => send(r.id)}
                    >
                      Send
                    </Btn>
                  )}
                </div>
              </div>
            </Card>
          ))}

          {!(list || []).length && (
            <Empty icon="▣" message="No reports found." />
          )}
        </div>
      )}
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
// SAMPLE REPORTS
// ═══════════════════════════════════════════════════════════════════════════════

export function SampleReports({ toast, isAdmin }) {
  const { data: list, reload, loading } = useAsync(() => samplesAPI.list(), []);
  const [file, setFile] = useState(null);
  const [severity, setSeverity] = useState('HIGH');
  const [vulnType, setVulnType] = useState('');
  const [uploading, setUploading] = useState(false);
  const { confirm, Dialog } = useConfirm();
  const upload = async () => { if (!file) return toast('Select a file first', 'error'); setUploading(true); try { await samplesAPI.upload(file, { severity, vuln_type: vulnType }); toast('Sample report uploaded'); setFile(null); setVulnType(''); reload(); } catch (e) { toast(e.message, 'error'); } finally { setUploading(false); } };
  const del = item => confirm(`Delete sample report "${item.filename}"?`, async () => { try { await samplesAPI.delete(item.doc_id); toast('Sample report deleted'); reload(); } catch (e) { toast(e.message, 'error'); } });
  return <div className="slide-in" style={{ padding: 32 }}><SectionHead title="Sample Reports" sub="Upload report examples used for advisory style reference." />{isAdmin && <Card style={{ marginBottom: 18 }}><div style={{ display: 'grid', gridTemplateColumns: '1fr 160px 220px auto', gap: 10, alignItems: 'end' }}><div><Lbl>PDF/TXT/Markdown File</Lbl><input type="file" onChange={e => setFile(e.target.files?.[0] || null)} style={{ color: T.subtle, fontFamily: T.head }} /></div><div><Lbl>Severity</Lbl><Sel value={severity} onChange={e => setSeverity(e.target.value)}>{['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(s => <option key={s}>{s}</option>)}</Sel></div><div><Lbl>Vulnerability Type</Lbl><Inp value={vulnType} onChange={e => setVulnType(e.target.value)} placeholder="RCE, Auth Bypass…" /></div><Btn variant="primary" onClick={upload} loading={uploading}>Upload</Btn></div></Card>}{Dialog}{loading ? <LoadingPage message="Loading sample reports…" /> : <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>{(list || []).map(item => <Card key={item.doc_id}><div style={{ display: 'flex', justifyContent: 'space-between', gap: 12 }}><div><div style={{ fontFamily: T.head, color: T.text, fontWeight: 700 }}>{item.filename}</div><div style={{ display: 'flex', gap: 6, marginTop: 6 }}>{item.severity && <Badge sev={item.severity} />}{item.vuln_type && <Tag>{item.vuln_type}</Tag>}{item.uploaded_at && <Tag>{fmt(item.uploaded_at)}</Tag>}</div></div>{isAdmin && <Btn sm variant="danger" onClick={() => del(item)}>Delete</Btn>}</div></Card>)}{!(list || []).length && <Empty icon="▤" message="No sample reports uploaded." />}</div>}</div>;
}

// ═══════════════════════════════════════════════════════════════════════════════
// USERS
// ═══════════════════════════════════════════════════════════════════════════════

export function Users({ toast, user }) {
  const { data: list, reload, loading } = useAsync(() => authAPI.listUsers(), []);
  const [form, setForm] = useState({ username: '', password: '', role: 'security_reader' });
  const [saving, setSaving] = useState(false);
  const [resetUser, setResetUser] = useState(null);
  const [newPassword, setNewPassword] = useState('');
  const { confirm, Dialog } = useConfirm();
  const create = async () => { if (!form.username || !form.password) return toast('Username and password required', 'error'); setSaving(true); try { await authAPI.createUser(form); toast('User created'); setForm({ username: '', password: '', role: 'security_reader' }); reload(); } catch (e) { toast(e.message, 'error'); } finally { setSaving(false); } };
  const changeRole = async (u, role) => { try { await authAPI.changeRole(u.id, role); toast('Role updated'); reload(); } catch (e) { toast(e.message, 'error'); } };
  const resetPassword = async () => { if (!newPassword || newPassword.length < 8) return toast('New password must be at least 8 characters', 'error'); try { await authAPI.resetPassword(resetUser.id, { new_password: newPassword }); toast(`Password reset for ${resetUser.username}`); setResetUser(null); setNewPassword(''); } catch (e) { toast(e.message, 'error'); } };
  const del = u => confirm(`Delete user "${u.username}"?`, async () => { try { await authAPI.deleteUser(u.id); toast('User deleted'); reload(); } catch (e) { toast(e.message, 'error'); } });
  return <div className="slide-in" style={{ padding: 32 }}><SectionHead title="User Management" sub="Create users, change roles, and reset forgotten passwords." /><Card style={{ marginBottom: 18 }}><div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 180px auto', gap: 10, alignItems: 'end' }}><div><Lbl>Username</Lbl><Inp value={form.username} onChange={e => setForm(f => ({ ...f, username: e.target.value }))} placeholder="analyst01" /></div><div><Lbl>Password</Lbl><Inp type="password" value={form.password} onChange={e => setForm(f => ({ ...f, password: e.target.value }))} placeholder="min 8 characters" /></div><div><Lbl>Role</Lbl><Sel value={form.role} onChange={e => setForm(f => ({ ...f, role: e.target.value }))}><option value="security_reader">security_reader</option><option value="security_admin">security_admin</option></Sel></div><Btn variant="primary" loading={saving} onClick={create}>Create</Btn></div></Card>{Dialog}{resetUser && <Modal title={`Reset password: ${resetUser.username}`} onClose={() => setResetUser(null)} width={420}><Lbl>New Password</Lbl><Inp type="password" value={newPassword} onChange={e => setNewPassword(e.target.value)} placeholder="min 8 characters" /><div style={{ display: 'flex', gap: 8, marginTop: 16 }}><Btn variant="primary" onClick={resetPassword}>Reset Password</Btn><Btn variant="ghost" onClick={() => setResetUser(null)}>Cancel</Btn></div></Modal>}{loading ? <LoadingPage message="Loading users…" /> : <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>{(list || []).map(u => <Card key={u.id}><div style={{ display: 'flex', justifyContent: 'space-between', gap: 12 }}><div><div style={{ fontFamily: T.head, color: T.text, fontWeight: 700 }}>{u.username}</div><div style={{ display: 'flex', gap: 6, marginTop: 6 }}><Tag>{u.role}</Tag><Tag>{u.is_active ? 'active' : 'disabled'}</Tag><Tag>Created {fmt(u.created_at)}</Tag></div></div><div style={{ display: 'flex', gap: 6, alignItems: 'flex-start' }}><Sel value={u.role} onChange={e => changeRole(u, e.target.value)} style={{ width: 170 }} disabled={u.id === user?.id}><option value="security_reader">security_reader</option><option value="security_admin">security_admin</option></Sel><Btn sm onClick={() => setResetUser(u)}>Reset Password</Btn><Btn sm variant="danger" disabled={u.id === user?.id} onClick={() => del(u)}>Delete</Btn></div></div></Card>)}</div>}</div>;
}

// ── Notifications: manage system alert recipients ────────────────────────────
export function Notifications({ toast }) {
  const { data: list, reload, loading } = useAsync(() => notificationsAPI.list(), []);
  const [form, setForm] = useState({ email: '', name: '', notify_openai: true, notify_feeds: true, notify_pipeline: true, notify_email_send: true });
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const { confirm, Dialog } = useConfirm();

  const add = async () => {
    if (!form.email || !form.email.includes('@')) return toast('Valid email required', 'error');
    setSaving(true);
    try {
      await notificationsAPI.create(form);
      toast('Recipient added');
      setForm({ email: '', name: '', notify_openai: true, notify_feeds: true, notify_pipeline: true, notify_email_send: true });
      reload();
    } catch (e) { toast(e.message, 'error'); }
    finally { setSaving(false); }
  };

  const toggle = async (r, field) => {
    try {
      await notificationsAPI.update(r.id, { [field]: !r[field] });
      reload();
    } catch (e) { toast(e.message, 'error'); }
  };

  const del = r => confirm(`Remove ${r.email} from system alerts?`, async () => {
    try { await notificationsAPI.delete(r.id); toast('Recipient removed'); reload(); }
    catch (e) { toast(e.message, 'error'); }
  });

  const sendTest = async () => {
    setTesting(true);
    try {
      const r = await notificationsAPI.test();
      toast(r.sent ? 'Test emails dispatched' : 'No alerts sent — check throttle or recipients', r.sent ? 'success' : 'warn');
    } catch (e) { toast(e.message, 'error'); }
    finally { setTesting(false); }
  };

  const CategoryToggle = ({ rec, field, label }) => (
    <button
      onClick={() => toggle(rec, field)}
      style={{
        padding: '4px 10px', borderRadius: 6, border: 'none', cursor: 'pointer',
        fontSize: 11, fontFamily: T.head, fontWeight: 600,
        background: rec[field] ? T.green + '22' : T.muted + '22',
        color: rec[field] ? T.green : T.muted,
        transition: 'all 0.15s',
      }}
      title={`${rec[field] ? 'Subscribed to' : 'Not subscribed to'} ${label} alerts`}
    >
      {label} {rec[field] ? '✓' : '✗'}
    </button>
  );

  return (
    <div className="slide-in" style={{ padding: 32 }}>
      <SectionHead
        title="System Alert Notifications"
        sub="Recipients listed below will receive emails when OpenAI quota is exhausted, feeds fail, the auto-pipeline errors, or report delivery fails."
        action={<Btn onClick={sendTest} loading={testing}>Send Test Alert</Btn>}
      />

      {Dialog}

      <Card style={{ marginBottom: 18 }}>
        <div style={{ fontFamily: T.head, fontSize: 13, color: T.text, fontWeight: 700, marginBottom: 10 }}>
          Add Recipient
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr auto', gap: 10, alignItems: 'end' }}>
          <div>
            <Lbl>Email *</Lbl>
            <Inp value={form.email} onChange={e => setForm(f => ({ ...f, email: e.target.value }))} placeholder="analyst@example.com" />
          </div>
          <div>
            <Lbl>Name (optional)</Lbl>
            <Inp value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} placeholder="Jane Doe" />
          </div>
          <Btn variant="primary" loading={saving} onClick={add}>+ Add</Btn>
        </div>
        <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, marginTop: 8 }}>
          New recipients receive all 4 categories of alerts by default. Toggle individual categories on the list below.
        </div>
      </Card>

      {loading ? <LoadingPage message="Loading recipients..." /> : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {(list || []).map(r => (
            <Card key={r.id}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12 }}>
                <div style={{ flex: 1 }}>
                  <div style={{ fontFamily: T.head, fontSize: 14, color: T.text, fontWeight: 700 }}>
                    {r.name || r.email}
                  </div>
                  <div style={{ fontFamily: T.mono, fontSize: 11, color: T.muted, marginTop: 2 }}>
                    {r.email}
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 10 }}>
                    <CategoryToggle rec={r} field="notify_openai"     label="OpenAI" />
                    <CategoryToggle rec={r} field="notify_feeds"      label="Feeds" />
                    <CategoryToggle rec={r} field="notify_pipeline"   label="Pipeline" />
                    <CategoryToggle rec={r} field="notify_email_send" label="Email Send" />
                    <button
                      onClick={() => toggle(r, 'enabled')}
                      style={{
                        padding: '4px 10px', borderRadius: 6, border: 'none', cursor: 'pointer',
                        fontSize: 11, fontFamily: T.head, fontWeight: 600,
                        background: r.enabled ? T.blue + '22' : T.red + '22',
                        color: r.enabled ? T.blue : T.red,
                      }}
                    >
                      {r.enabled ? 'Enabled' : 'Disabled'}
                    </button>
                  </div>
                </div>
                <Btn sm variant="danger" onClick={() => del(r)}>Remove</Btn>
              </div>
            </Card>
          ))}
          {!(list || []).length && <Empty icon="!" message="No notification recipients configured yet." />}
        </div>
      )}
    </div>
  );
}


// ── Patch Tuesday: bulk client bulletin composer ──────────────────────────────

const PT_DEFAULT_BODY = `Hi Team,

Microsoft has released its [MONTH YEAR] Patch Tuesday security updates, addressing [TOTAL] vulnerabilities, including [N] Critical and [N] Important vulnerabilities. The updates cover a broad range of Microsoft products and services, including Windows, Windows Server, Active Directory, Exchange Server, SharePoint Server, SQL Server, Azure, and developer tools.

[Describe any actively-exploited zero-days / CISA KEV entries here, e.g.:]
- CVE-XXXX-XXXXX – [title]
- CVE-XXXX-XXXXX – [title]

[Call out notable Critical / network-reachable RCEs here with CVSS scores.]

Organisations should prioritise vulnerabilities based on active exploitation, exposure, severity, and business criticality. Applying these updates promptly will help reduce the risk of exploitation and protect enterprise environments.`;

export function PatchTuesday({ toast }) {
  const [subject,     setSubject]     = useState('[MONTH YEAR] Patch Tuesday Security Updates');
  const [body,        setBody]        = useState(PT_DEFAULT_BODY);
  const [pdfFile,     setPdfFile]     = useState(null);
  const [selectedIds, setSelectedIds] = useState(new Set());
  const [testSending, setTestSending] = useState(false);
  const [sending,     setSending]     = useState(false);
  const [results,     setResults]     = useState(null);
  const [showConfirm, setShowConfirm] = useState(false);
  const [showHistory, setShowHistory] = useState(false);

  const { data: clients, loading: clientsLoading }      = useAsync(() => clientsAPI.list(), []);
  const { data: historyData, reload: reloadHistory }    = useAsync(() => patchTuesdayAPI.history(50), []);

  const allSelected = !!(clients && clients.length > 0 && selectedIds.size === clients.length);

  const toggleAll = () => {
    if (allSelected) setSelectedIds(new Set());
    else setSelectedIds(new Set((clients || []).map(c => c.id)));
  };

  const toggleClient = id => {
    setSelectedIds(prev => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id); else next.add(id);
      return next;
    });
  };

  const selectedClients = (clients || []).filter(c => selectedIds.has(c.id));

  const handlePdf = e => {
    const f = e.target.files?.[0] || null;
    if (!f) { setPdfFile(null); return; }
    if (!f.type.includes('pdf') && !f.name.toLowerCase().endsWith('.pdf')) {
      toast('Only PDF files are accepted', 'error');
      e.target.value = '';
      return;
    }
    if (f.size > 3 * 1024 * 1024) {
      toast(`PDF is ${Math.round(f.size / 1024)} KB — exceeds the 3 MB limit`, 'error');
      e.target.value = '';
      return;
    }
    setPdfFile(f);
  };

  const doSend = async (testMode) => {
    if (!subject.trim()) return toast('Subject cannot be empty', 'error');
    if (!body.trim())    return toast('Message body cannot be empty', 'error');
    if (!testMode && selectedIds.size === 0) return toast('Select at least one client', 'error');

    const fd = new FormData();
    fd.append('subject', subject.trim());
    fd.append('body',    body.trim());
    fd.append('test',    testMode ? 'true' : 'false');
    if (!testMode) selectedClients.forEach(c => fd.append('client_ids', c.id));
    if (pdfFile) fd.append('pdf', pdfFile);

    testMode ? setTestSending(true) : setSending(true);
    setResults(null);
    try {
      const r = await patchTuesdayAPI.send(fd);
      setResults({ test: testMode, ...r });
      reloadHistory();
      if (r.ok) toast(testMode ? 'Test email sent' : `Sent to ${r.sent} client(s)`, 'success');
      else      toast(`${r.failed} send(s) failed — see results below`, 'error');
    } catch (e) {
      toast(e.message, 'error');
    } finally {
      testMode ? setTestSending(false) : setSending(false);
      setShowConfirm(false);
    }
  };

  return (
    <div className="slide-in" style={{ padding: 32 }}>
      <SectionHead
        title="Patch Tuesday Bulletin"
        sub="Compose and send a bulk security bulletin to selected clients via Microsoft Graph. Each client receives an individual email — one failure does not block others."
      />

      {/* ── Compose ── */}
      <Card style={{ marginBottom: 18 }}>
        <div style={{ fontFamily: T.head, fontSize: 13, color: T.text, fontWeight: 700, marginBottom: 16 }}>
          Compose Message
        </div>

        <div style={{ marginBottom: 14 }}>
          <Lbl>Subject *</Lbl>
          <Inp
            value={subject}
            onChange={e => setSubject(e.target.value)}
            placeholder="[MONTH YEAR] Patch Tuesday Security Updates"
          />
        </div>

        <div style={{ marginBottom: 16 }}>
          <Lbl>Message Body *</Lbl>
          <Textarea
            value={body}
            onChange={e => setBody(e.target.value)}
            rows={20}
            style={{ fontFamily: T.mono, fontSize: 12, lineHeight: 1.75 }}
          />
        </div>

        <div>
          <Lbl>PDF Attachment (optional)</Lbl>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
            <label style={{
              display: 'inline-flex', alignItems: 'center', gap: 8, cursor: 'pointer',
              background: T.surface, border: `1px solid ${T.border}`, borderRadius: 6,
              padding: '7px 14px', fontFamily: T.head, fontSize: 13, color: T.subtle,
              transition: 'border-color .12s',
            }}>
              <input type="file" accept=".pdf,application/pdf" onChange={handlePdf} style={{ display: 'none' }} />
              📎 Choose PDF…
            </label>

            {pdfFile ? (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={{ fontFamily: T.mono, fontSize: 12, color: T.green }}>
                  ✓ {pdfFile.name} ({Math.round(pdfFile.size / 1024)} KB)
                </span>
                <Btn sm variant="danger" onClick={() => setPdfFile(null)}>✕ Remove</Btn>
              </div>
            ) : (
              <span style={{ fontFamily: T.mono, fontSize: 11, color: T.muted }}>No file chosen</span>
            )}
          </div>
          <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, marginTop: 6 }}>
            PDF only · max 3 MB (Microsoft Graph inline attachment limit — larger files will be rejected)
          </div>
        </div>
      </Card>

      {/* ── Client selection ── */}
      <Card style={{ marginBottom: 18 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
          <div style={{ fontFamily: T.head, fontSize: 13, color: T.text, fontWeight: 700 }}>
            Select Recipients
            {selectedIds.size > 0 && (
              <span style={{ fontFamily: T.mono, fontSize: 11, color: T.blue, marginLeft: 10 }}>
                {selectedIds.size} selected
              </span>
            )}
          </div>
          <Btn sm onClick={toggleAll}>
            {allSelected ? 'Deselect All' : `Select All (${(clients || []).length})`}
          </Btn>
        </div>

        {clientsLoading ? (
          <LoadingPage message="Loading clients…" />
        ) : !(clients || []).length ? (
          <Empty icon="◈" message="No clients found. Add clients first." />
        ) : (
          <div style={{ maxHeight: 300, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 5, paddingRight: 4 }}>
            {(clients || []).map(c => {
              const checked = selectedIds.has(c.id);
              return (
                <div
                  key={c.id}
                  onClick={() => toggleClient(c.id)}
                  style={{
                    display: 'flex', alignItems: 'center', gap: 12,
                    padding: '9px 12px', borderRadius: 7, cursor: 'pointer',
                    border: `1px solid ${checked ? T.blue + '66' : T.border}`,
                    background: checked ? T.blue + '12' : T.surface,
                    transition: 'all .1s',
                  }}
                >
                  <div style={{
                    width: 16, height: 16, borderRadius: 4, flexShrink: 0,
                    border: `2px solid ${checked ? T.blue : T.muted + '88'}`,
                    background: checked ? T.blue : 'transparent',
                    display: 'flex', alignItems: 'center', justifyContent: 'center',
                    transition: 'all .1s',
                  }}>
                    {checked && <span style={{ color: '#fff', fontSize: 9, fontWeight: 800, lineHeight: 1 }}>✓</span>}
                  </div>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ fontFamily: T.head, fontSize: 13, color: T.text, fontWeight: checked ? 600 : 400 }}>
                      {c.name}
                      {c.company && <span style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, marginLeft: 8 }}>{c.company}</span>}
                    </div>
                    <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, marginTop: 2, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      TO: {c.email}
                      {c.email_cc && <span style={{ marginLeft: 10 }}>CC: {c.email_cc}</span>}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Card>

      {/* ── Action buttons ── */}
      <div style={{ display: 'flex', gap: 10, marginBottom: 24, flexWrap: 'wrap', alignItems: 'center' }}>
        <Btn variant="teal" loading={testSending} onClick={() => doSend(true)}>
          Send test to dinakaran@mitesp.com
        </Btn>
        <Btn
          variant="primary"
          loading={sending}
          disabled={selectedIds.size === 0}
          onClick={() => setShowConfirm(true)}
        >
          Send to {selectedIds.size || 0} selected client{selectedIds.size !== 1 ? 's' : ''} →
        </Btn>
        {selectedIds.size === 0 && (
          <span style={{ fontFamily: T.mono, fontSize: 11, color: T.muted }}>
            Select at least one client to enable bulk send
          </span>
        )}
      </div>

      {/* ── Confirmation modal ── */}
      {showConfirm && (
        <Modal title={`Confirm: send to ${selectedClients.length} client${selectedClients.length !== 1 ? 's' : ''}`} onClose={() => setShowConfirm(false)} width={580}>
          <div style={{ fontFamily: T.mono, fontSize: 12, color: T.muted, marginBottom: 4 }}>
            Subject: <span style={{ color: T.text }}>{subject}</span>
          </div>
          {!pdfFile && (
            <div style={{ fontFamily: T.mono, fontSize: 11, color: T.orange, marginBottom: 12, marginTop: 8 }}>
              ⚠ No PDF attached — this will send the text body only.
            </div>
          )}
          {pdfFile && (
            <div style={{ fontFamily: T.mono, fontSize: 11, color: T.green, marginBottom: 12, marginTop: 8 }}>
              📎 Attachment: {pdfFile.name} ({Math.round(pdfFile.size / 1024)} KB)
            </div>
          )}
          <div style={{ fontFamily: T.head, fontSize: 12, color: T.muted, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 8 }}>
            Recipients
          </div>
          <div style={{ maxHeight: 320, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 6, marginBottom: 22 }}>
            {selectedClients.map(c => (
              <div key={c.id} style={{
                padding: '9px 12px', borderRadius: 7,
                background: T.surface, border: `1px solid ${T.border}`,
              }}>
                <div style={{ fontFamily: T.head, fontSize: 13, color: T.text, fontWeight: 600 }}>{c.name}</div>
                <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, marginTop: 3 }}>
                  TO: {c.email}
                  {c.email_cc && <span style={{ marginLeft: 10 }}>CC: {c.email_cc}</span>}
                </div>
              </div>
            ))}
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <Btn variant="primary" loading={sending} onClick={() => doSend(false)}>
              Send now
            </Btn>
            <Btn variant="ghost" onClick={() => setShowConfirm(false)}>Cancel</Btn>
          </div>
        </Modal>
      )}

      {/* ── Per-client results ── */}
      {results && (
        <Card style={{ marginBottom: 18, borderColor: results.ok ? T.green + '55' : T.orange + '55' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
            <div style={{ fontFamily: T.head, fontSize: 14, color: T.text, fontWeight: 700 }}>
              {results.test
                ? 'Test Send Result'
                : `Send Results — ${results.sent} sent · ${results.failed} failed`}
            </div>
            <Btn sm onClick={() => setResults(null)}>✕ Dismiss</Btn>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
            {(results.results || []).map((r, i) => (
              <div key={i} style={{
                display: 'flex', alignItems: 'flex-start', gap: 12, padding: '9px 12px', borderRadius: 6,
                background: T.surface,
                border: `1px solid ${r.success ? T.green + '44' : T.red + '44'}`,
              }}>
                <span style={{ color: r.success ? T.green : T.red, fontSize: 15, flexShrink: 0, marginTop: 1 }}>
                  {r.success ? '✓' : '✗'}
                </span>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ fontFamily: T.head, fontSize: 13, color: r.success ? T.green : T.red, fontWeight: 600 }}>
                    {r.client_name}
                  </div>
                  <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, marginTop: 2 }}>
                    {r.email}
                  </div>
                  {r.error && (
                    <div style={{ fontFamily: T.mono, fontSize: 10, color: T.red, marginTop: 4, wordBreak: 'break-word' }}>
                      {r.error}
                    </div>
                  )}
                </div>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* ── Send history ── */}
      <Card>
        <div
          style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', cursor: 'pointer', marginBottom: showHistory ? 14 : 0 }}
          onClick={() => setShowHistory(v => !v)}
        >
          <div style={{ fontFamily: T.head, fontSize: 13, color: T.text, fontWeight: 700 }}>
            Send History
            {historyData && historyData.length > 0 && (
              <span style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, marginLeft: 8 }}>
                ({historyData.length} entries)
              </span>
            )}
          </div>
          <span style={{ fontFamily: T.mono, fontSize: 11, color: T.muted }}>{showHistory ? '▲ hide' : '▼ show'}</span>
        </div>

        {showHistory && (
          historyData && historyData.length > 0 ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
              {historyData.map(r => (
                <div key={r.id} style={{
                  display: 'flex', alignItems: 'center', gap: 10, padding: '7px 10px',
                  borderRadius: 6, background: T.surface,
                  border: `1px solid ${r.success ? T.green + '22' : T.red + '22'}`,
                }}>
                  <span style={{ color: r.success ? T.green : T.red, fontSize: 13, flexShrink: 0 }}>
                    {r.success ? '✓' : '✗'}
                  </span>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ fontFamily: T.head, fontSize: 12, color: T.text, display: 'flex', alignItems: 'center', gap: 6 }}>
                      {r.client_name}
                      {r.is_test && (
                        <span style={{ fontFamily: T.mono, fontSize: 9, color: T.muted, background: T.border, borderRadius: 3, padding: '1px 5px' }}>
                          TEST
                        </span>
                      )}
                    </div>
                    <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, marginTop: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {r.subject}
                    </div>
                  </div>
                  <div style={{ fontFamily: T.mono, fontSize: 10, color: T.muted, flexShrink: 0, textAlign: 'right' }}>
                    <div>{fmt(r.sent_at)}</div>
                    <div style={{ marginTop: 2 }}>{r.triggered_by}</div>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <Empty icon="📭" message="No sends yet." />
          )
        )}
      </Card>
    </div>
  );
}

