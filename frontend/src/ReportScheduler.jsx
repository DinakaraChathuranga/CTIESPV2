// src/ReportScheduler.jsx — Custom Report Scheduler
import { useState } from 'react';
import { format } from 'date-fns';
import {
  T, Btn, Card, Inp, Sel, Lbl, Modal, SectionHead, Empty, LoadingPage,
  useAsync, useConfirm,
} from './ui.jsx';
import { schedulesAPI, clientsAPI } from './api.js';

const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const fmt = d => (d ? format(new Date(d), 'EEE dd MMM yyyy HH:mm') : '—');
const browserTz = () => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch { return 'UTC'; } };
const TZ_LIST = (() => {
  try { return Intl.supportedValuesOf('timeZone'); } catch { return ['UTC', 'Asia/Colombo', 'Asia/Kolkata', 'Asia/Dubai', 'Europe/London']; }
})();

const EMPTY = () => ({
  name: 'Weekly CTI alert summary',
  description: '',
  enabled: true,
  frequency: 'weekly',
  days_of_week: [0],
  day_of_month: 1,
  run_dates: [],
  time_of_day: '08:00',
  timezone: browserTz(),
  lookback_days: 7,
  content: 'sent_reports',
  client_ids: [],
  min_severity: '',
  send_when_empty: true,
  recipients: '',
  cc: '',
});

const splitEmails = s => (s || '').split(/[\s,;]+/).map(x => x.trim()).filter(Boolean);

const STATUS_COLOR = { sent: T.green, failed: T.red, skipped_empty: T.orange, running: T.blue };

function Pill({ children, color = T.subtle }) {
  return (
    <span style={{
      fontFamily: T.mono, fontSize: 10, color, border: `1px solid ${color}55`,
      background: `${color}14`, borderRadius: 4, padding: '2px 7px', whiteSpace: 'nowrap',
    }}>{children}</span>
  );
}

function Toggle({ on, onClick, children }) {
  return (
    <button onClick={onClick} type="button" style={{
      padding: '5px 10px', borderRadius: 6, cursor: 'pointer', fontFamily: T.head, fontSize: 12,
      border: `1px solid ${on ? T.blue : T.border}`, background: on ? `${T.blue}22` : 'transparent',
      color: on ? T.text : T.muted,
    }}>{children}</button>
  );
}

function ScheduleForm({ initial, clients, onCancel, onSaved, toast }) {
  const [f, setF] = useState(initial);
  const [newDate, setNewDate] = useState('');
  const [saving, setSaving] = useState(false);
  const set = (k, v) => setF(x => ({ ...x, [k]: v }));
  const toggleIn = (k, v) => set(k, f[k].includes(v) ? f[k].filter(x => x !== v) : [...f[k], v]);

  const save = async () => {
    const recipients = splitEmails(f.recipients);
    if (!f.name.trim()) return toast('Name is required', 'error');
    if (!recipients.length) return toast('Add at least one recipient email', 'error');
    const body = {
      ...f,
      recipients,
      cc: splitEmails(f.cc),
      min_severity: f.min_severity || null,
      lookback_days: Number(f.lookback_days) || 7,
      day_of_month: f.frequency === 'monthly' ? Number(f.day_of_month) || 1 : null,
      days_of_week: f.frequency === 'weekly' ? f.days_of_week : null,
      run_dates: f.frequency === 'dates' ? f.run_dates : null,
    };
    delete body.id;
    setSaving(true);
    try {
      const saved = f.id ? await schedulesAPI.update(f.id, body) : await schedulesAPI.create(body);
      toast(f.id ? 'Schedule updated' : 'Schedule created');
      onSaved(saved);
    } catch (e) { toast(e.message, 'error'); }
    finally { setSaving(false); }
  };

  return (
    <Modal title={f.id ? 'Edit report schedule' : 'New report schedule'} onClose={onCancel} width={720}>
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 14 }}>
        <div style={{ gridColumn: '1 / -1' }}>
          <Lbl>Name</Lbl>
          <Inp value={f.name} onChange={e => set('name', e.target.value)} placeholder="Weekly CTI alert summary" />
        </div>

        <div>
          <Lbl>Frequency</Lbl>
          <Sel value={f.frequency} onChange={e => set('frequency', e.target.value)}>
            <option value="daily">Every day</option>
            <option value="weekly">Weekly (choose days)</option>
            <option value="monthly">Monthly (choose day)</option>
            <option value="dates">On selected dates</option>
          </Sel>
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: '110px 1fr', gap: 8 }}>
          <div>
            <Lbl>Time</Lbl>
            <Inp type="time" value={f.time_of_day} onChange={e => set('time_of_day', e.target.value)} />
          </div>
          <div>
            <Lbl>Time zone</Lbl>
            <Sel value={f.timezone} onChange={e => set('timezone', e.target.value)}>
              {(TZ_LIST.includes(f.timezone) ? TZ_LIST : [f.timezone, ...TZ_LIST]).map(z => <option key={z} value={z}>{z}</option>)}
            </Sel>
          </div>
        </div>

        {f.frequency === 'weekly' && (
          <div style={{ gridColumn: '1 / -1' }}>
            <Lbl>Days of week</Lbl>
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              {DAYS.map((d, i) => <Toggle key={d} on={f.days_of_week.includes(i)} onClick={() => toggleIn('days_of_week', i)}>{d}</Toggle>)}
            </div>
          </div>
        )}
        {f.frequency === 'monthly' && (
          <div>
            <Lbl>Day of month (31 = last day)</Lbl>
            <Inp type="number" value={f.day_of_month} onChange={e => set('day_of_month', e.target.value)} />
          </div>
        )}
        {f.frequency === 'dates' && (
          <div style={{ gridColumn: '1 / -1' }}>
            <Lbl>Dates</Lbl>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <Inp type="date" value={newDate} onChange={e => setNewDate(e.target.value)} style={{ width: 180 }} />
              <Btn sm onClick={() => { if (newDate && !f.run_dates.includes(newDate)) set('run_dates', [...f.run_dates, newDate].sort()); setNewDate(''); }}>Add date</Btn>
            </div>
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 8 }}>
              {f.run_dates.map(d => (
                <span key={d} onClick={() => set('run_dates', f.run_dates.filter(x => x !== d))} style={{ cursor: 'pointer' }} title="Remove">
                  <Pill color={T.blue}>{d} ✕</Pill>
                </span>
              ))}
              {!f.run_dates.length && <span style={{ fontFamily: T.head, fontSize: 12, color: T.muted }}>No dates yet</span>}
            </div>
          </div>
        )}

        <div>
          <Lbl>Report contents</Lbl>
          <Sel value={f.content} onChange={e => set('content', e.target.value)}>
            <option value="sent_reports">Advisories sent to clients</option>
            <option value="alerts">All alerts raised (any status)</option>
          </Sel>
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
          <div>
            <Lbl>Covering last (days)</Lbl>
            <Inp type="number" value={f.lookback_days} onChange={e => set('lookback_days', e.target.value)} />
          </div>
          <div>
            <Lbl>Min severity</Lbl>
            <Sel value={f.min_severity || ''} onChange={e => set('min_severity', e.target.value)}>
              <option value="">Any</option>
              {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(s => <option key={s} value={s}>{s}</option>)}
            </Sel>
          </div>
        </div>

        <div style={{ gridColumn: '1 / -1' }}>
          <Lbl>Clients (none selected = all clients)</Lbl>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            {(clients || []).map(c => <Toggle key={c.id} on={f.client_ids.includes(c.id)} onClick={() => toggleIn('client_ids', c.id)}>{c.name}</Toggle>)}
          </div>
        </div>

        <div style={{ gridColumn: '1 / -1' }}>
          <Lbl>Recipients (comma or new line separated)</Lbl>
          <Inp value={f.recipients} onChange={e => set('recipients', e.target.value)} placeholder="soc-lead@yourcompany.com, manager@yourcompany.com" />
        </div>
        <div style={{ gridColumn: '1 / -1' }}>
          <Lbl>CC (optional)</Lbl>
          <Inp value={f.cc} onChange={e => set('cc', e.target.value)} placeholder="" />
        </div>

        <div style={{ gridColumn: '1 / -1', display: 'flex', gap: 18, fontFamily: T.head, fontSize: 13, color: T.subtle }}>
          <label style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
            <input type="checkbox" checked={f.enabled} onChange={e => set('enabled', e.target.checked)} /> Enabled
          </label>
          <label style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
            <input type="checkbox" checked={f.send_when_empty} onChange={e => set('send_when_empty', e.target.checked)} /> Send even when there is nothing to report
          </label>
        </div>
      </div>

      <div style={{ display: 'flex', gap: 8, marginTop: 22 }}>
        <Btn variant="primary" loading={saving} onClick={save}>{f.id ? 'Save changes' : 'Create schedule'}</Btn>
        <Btn onClick={onCancel}>Cancel</Btn>
      </div>
    </Modal>
  );
}

function RunsModal({ schedule, onClose }) {
  const { data, loading } = useAsync(() => schedulesAPI.runs(schedule.id), [schedule.id]);
  return (
    <Modal title={`Run history — ${schedule.name}`} onClose={onClose} width={760}>
      {loading ? <LoadingPage message="Loading runs…" /> : !(data || []).length ? <Empty icon="◷" message="No runs yet." /> : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {data.map(r => (
            <div key={r.id} style={{ border: `1px solid ${T.border}`, borderRadius: 8, padding: '10px 12px' }}>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                <Pill color={STATUS_COLOR[r.status] || T.subtle}>{r.status}</Pill>
                {r.is_test && <Pill color={T.orange}>test</Pill>}
                <span style={{ fontFamily: T.head, fontSize: 13, color: T.text }}>{fmt(r.started_at)}</span>
                <span style={{ fontFamily: T.mono, fontSize: 11, color: T.muted }}>{r.item_count} item(s) · by {r.triggered_by}</span>
              </div>
              <div style={{ fontFamily: T.mono, fontSize: 11, color: T.muted, marginTop: 4 }}>
                Period {fmt(r.period_start)} → {fmt(r.period_end)} · to {(r.recipients || []).join(', ')}
              </div>
              {r.error && <div style={{ fontFamily: T.mono, fontSize: 11, color: T.red, marginTop: 4 }}>{r.error}</div>}
            </div>
          ))}
        </div>
      )}
    </Modal>
  );
}

function TestModal({ schedule, onClose, toast, onDone }) {
  const [to, setTo] = useState((schedule.recipients || []).join(', '));
  const [sending, setSending] = useState(false);
  const send = async () => {
    const recipients = splitEmails(to);
    if (!recipients.length) return toast('Add at least one recipient', 'error');
    setSending(true);
    try {
      const r = await schedulesAPI.test(schedule.id, recipients);
      toast(`Test report sent to ${recipients.join(', ')} (${r.item_count} item(s))`);
      onDone();
      onClose();
    } catch (e) { toast(e.message, 'error'); }
    finally { setSending(false); }
  };
  return (
    <Modal title={`Send test now — ${schedule.name}`} onClose={onClose} width={520}>
      <div style={{ fontFamily: T.head, fontSize: 13, color: T.subtle, marginBottom: 12 }}>
        Builds the report for the last {schedule.lookback_days} day(s) and emails it right away, marked TEST.
        CC addresses are skipped and the regular schedule is not affected.
      </div>
      <Lbl>Send to</Lbl>
      <Inp value={to} onChange={e => setTo(e.target.value)} />
      <div style={{ display: 'flex', gap: 8, marginTop: 16 }}>
        <Btn variant="primary" loading={sending} onClick={send}>Send test</Btn>
        <Btn onClick={onClose}>Cancel</Btn>
      </div>
    </Modal>
  );
}

function PreviewModal({ schedule, onClose, toast }) {
  const { data: html, loading, error } = useAsync(() => schedulesAPI.previewHtml(schedule.id), [schedule.id]);
  const downloadCsv = async () => {
    try { await schedulesAPI.downloadCsv(schedule.id); } catch (e) { toast(e.message, 'error'); }
  };
  return (
    <Modal title={`Preview — ${schedule.name}`} onClose={onClose} width={860}>
      <div style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
        <Btn sm onClick={downloadCsv}>Download CSV</Btn>
        <span style={{ fontFamily: T.head, fontSize: 12, color: T.muted, alignSelf: 'center' }}>What the email would contain if it were sent now. Nothing is sent.</span>
      </div>
      {loading ? <LoadingPage message="Building preview…" /> : error ? <div style={{ color: T.red }}>{error}</div> : (
        <iframe title="preview" sandbox="" srcDoc={html} style={{ width: '100%', height: '65vh', border: `1px solid ${T.border}`, borderRadius: 8, background: '#fff' }} />
      )}
    </Modal>
  );
}

export function ReportScheduler({ toast, isAdmin }) {
  const { data: list, loading, reload } = useAsync(() => schedulesAPI.list(), []);
  const { data: clients } = useAsync(() => clientsAPI.list(), []);
  const { confirm, Dialog } = useConfirm();
  const [editing, setEditing] = useState(null);
  const [runsFor, setRunsFor] = useState(null);
  const [testFor, setTestFor] = useState(null);
  const [previewFor, setPreviewFor] = useState(null);

  const clientName = id => (clients || []).find(c => c.id === id)?.name || 'deleted client';

  const openEdit = s => setEditing({
    ...EMPTY(), ...s,
    min_severity: s.min_severity || '',
    day_of_month: s.day_of_month || 1,
    days_of_week: s.days_of_week || [],
    run_dates: s.run_dates || [],
    client_ids: s.client_ids || [],
    recipients: (s.recipients || []).join(', '),
    cc: (s.cc || []).join(', '),
  });

  const toggleEnabled = async s => {
    try {
      await schedulesAPI.update(s.id, {
        ...s, enabled: !s.enabled, min_severity: s.min_severity || null,
        days_of_week: s.frequency === 'weekly' ? s.days_of_week : null,
        run_dates: s.frequency === 'dates' ? s.run_dates : null,
        day_of_month: s.frequency === 'monthly' ? s.day_of_month : null,
      });
      reload();
    } catch (e) { toast(e.message, 'error'); }
  };

  const del = s => confirm(`Delete schedule "${s.name}"? Its run history is deleted too.`, async () => {
    try { await schedulesAPI.delete(s.id); toast('Schedule deleted'); reload(); }
    catch (e) { toast(e.message, 'error'); }
  });

  return (
    <div className="slide-in" style={{ padding: 32 }}>
      <SectionHead
        title="Custom Report Scheduler"
        sub="Email a summary (HTML + CSV) of the CTI advisories and alerts shared with clients, on the days you choose."
        action={isAdmin && <Btn variant="primary" onClick={() => setEditing(EMPTY())}>+ New schedule</Btn>}
      />
      {Dialog}
      {editing && (
        <ScheduleForm initial={editing} clients={clients} toast={toast}
          onCancel={() => setEditing(null)} onSaved={() => { setEditing(null); reload(); }} />
      )}
      {runsFor && <RunsModal schedule={runsFor} onClose={() => setRunsFor(null)} />}
      {testFor && <TestModal schedule={testFor} toast={toast} onDone={reload} onClose={() => setTestFor(null)} />}
      {previewFor && <PreviewModal schedule={previewFor} toast={toast} onClose={() => setPreviewFor(null)} />}

      {loading ? <LoadingPage message="Loading schedules…" /> : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {(list || []).map(s => (
            <Card key={s.id}>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: 16, alignItems: 'flex-start' }}>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                    <span style={{ fontFamily: T.head, fontWeight: 700, fontSize: 15, color: T.text }}>{s.name}</span>
                    <Pill color={s.enabled ? T.green : T.muted}>{s.enabled ? 'enabled' : 'paused'}</Pill>
                    {s.last_status && <Pill color={STATUS_COLOR[s.last_status] || T.subtle}>last: {s.last_status}</Pill>}
                  </div>
                  <div style={{ fontFamily: T.head, fontSize: 13, color: T.subtle, marginTop: 6 }}>
                    {s.summary} · {s.content === 'sent_reports' ? 'advisories sent' : 'all alerts'} from the last {s.lookback_days} day(s)
                    {s.min_severity ? ` · ${s.min_severity}+` : ''}
                  </div>
                  <div style={{ fontFamily: T.mono, fontSize: 11, color: T.muted, marginTop: 6 }}>
                    Next run: {s.enabled && s.next_run_at ? fmt(s.next_run_at) : '—'} · Last run: {fmt(s.last_run_at)}
                  </div>
                  <div style={{ fontFamily: T.mono, fontSize: 11, color: T.muted, marginTop: 4 }}>
                    To: {(s.recipients || []).join(', ')}{(s.cc || []).length ? ` · CC: ${s.cc.join(', ')}` : ''}
                  </div>
                  {(s.client_ids || []).length > 0 && (
                    <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', marginTop: 6 }}>
                      {s.client_ids.map(id => <Pill key={id}>{clientName(id)}</Pill>)}
                    </div>
                  )}
                  {s.last_error && <div style={{ fontFamily: T.mono, fontSize: 11, color: T.red, marginTop: 6 }}>{s.last_error}</div>}
                </div>
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', justifyContent: 'flex-end', maxWidth: 360 }}>
                  <Btn sm onClick={() => setPreviewFor(s)}>Preview</Btn>
                  <Btn sm onClick={() => setRunsFor(s)}>History</Btn>
                  {isAdmin && <Btn sm variant="teal" onClick={() => setTestFor(s)}>Send test now</Btn>}
                  {isAdmin && <Btn sm onClick={() => toggleEnabled(s)}>{s.enabled ? 'Pause' : 'Resume'}</Btn>}
                  {isAdmin && <Btn sm onClick={() => openEdit(s)}>Edit</Btn>}
                  {isAdmin && <Btn sm variant="danger" onClick={() => del(s)}>Delete</Btn>}
                </div>
              </div>
            </Card>
          ))}
          {!(list || []).length && <Empty icon="🗓" message={isAdmin ? 'No schedules yet. Create one, e.g. a weekly CTI alert summary every Monday.' : 'No schedules yet.'} />}
        </div>
      )}
    </div>
  );
}
