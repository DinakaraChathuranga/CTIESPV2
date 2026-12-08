// src/MatchExclusions.jsx — keywords / product names ignored by all automatic matching
import { useState } from 'react';
import { format } from 'date-fns';
import { T, Btn, Card, Inp, Lbl, SectionHead, Empty, LoadingPage, useAsync, useConfirm } from './ui.jsx';
import { exclusionsAPI } from './api.js';

const fmt = d => (d ? format(new Date(d), 'dd MMM yyyy') : '—');

function Chip({ children, color = T.subtle }) {
  return (
    <span style={{
      fontFamily: T.mono, fontSize: 10, color, border: `1px solid ${color}55`,
      borderRadius: 4, padding: '2px 6px', marginRight: 4, display: 'inline-block', marginBottom: 4,
    }}>{children}</span>
  );
}

export function MatchExclusions({ toast, isAdmin }) {
  const { data, loading, error, reload } = useAsync(() => exclusionsAPI.list(), []);
  const { confirm, Dialog } = useConfirm();
  const [keyword, setKeyword] = useState('');
  const [note, setNote] = useState('');
  const [preview, setPreview] = useState(null);
  const [busy, setBusy] = useState(false);

  const doPreview = async () => {
    if (keyword.trim().length < 2) return toast('Enter at least 2 characters', 'error');
    setBusy(true);
    try { setPreview(await exclusionsAPI.preview(keyword.trim())); }
    catch (e) { toast(e.message, 'error'); }
    setBusy(false);
  };

  const add = async () => {
    if (keyword.trim().length < 2) return toast('Enter at least 2 characters', 'error');
    setBusy(true);
    try {
      const r = await exclusionsAPI.create({ keyword: keyword.trim(), note: note.trim() || null });
      toast(`'${r.keyword}' will be ignored by automatic matching`);
      setKeyword(''); setNote(''); setPreview(null);
      reload();
    } catch (e) { toast(e.message, 'error'); }
    setBusy(false);
  };

  const toggle = async ex => {
    try { await exclusionsAPI.update(ex.id, { enabled: !ex.enabled }); reload(); }
    catch (e) { toast(e.message, 'error'); }
  };

  const remove = ex => confirm(
    `Remove '${ex.keyword}'? Matching for it starts again with the next new CVEs.`,
    async () => {
      try { await exclusionsAPI.delete(ex.id); toast('Removed'); reload(); }
      catch (e) { toast(e.message, 'error'); }
    },
  );

  const rows = data || [];

  return (
    <div style={{ padding: 32, maxWidth: 1000 }}>
      {Dialog}
      <SectionHead
        title="Match Exclusions"
        sub="Keywords and product names ignored by local matching, AI CVE screening and the auto-pipeline"
      />

      <Card style={{ marginBottom: 20 }}>
        <div style={{ fontFamily: T.head, color: T.subtle, fontSize: 13, lineHeight: 1.6, marginBottom: 14 }}>
          A CVE is skipped when its affected products, CPE vendor/product or title contain a keyword
          (whole word, not case-sensitive). Client assets whose name contains a keyword are left out of
          automatic matching too. Existing alerts are not changed. Changes apply within a minute.
          Microsoft and Windows products are already left out of the scheduled AI check by the built-in
          guardrail, so add them here only if you want them out of local matching too.
        </div>
        {isAdmin ? (
          <>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1.4fr auto auto', gap: 10, alignItems: 'end' }}>
              <div>
                <Lbl>Keyword or product name</Lbl>
                <Inp value={keyword} placeholder="e.g. microsoft, oracle java"
                     onChange={e => { setKeyword(e.target.value); setPreview(null); }}
                     onKeyDown={e => e.key === 'Enter' && add()} />
              </div>
              <div>
                <Lbl>Note (optional)</Lbl>
                <Inp value={note} placeholder="Why it is excluded" onChange={e => setNote(e.target.value)} />
              </div>
              <Btn onClick={doPreview} disabled={busy}>Preview impact</Btn>
              <Btn variant="primary" onClick={add} loading={busy}>Add</Btn>
            </div>
            {preview && (
              <div style={{ marginTop: 14, fontFamily: T.head, fontSize: 12, color: T.subtle }}>
                <b style={{ color: T.text }}>'{preview.keyword}'</b> matches {preview.assets_matched} client asset(s)
                and {preview.cves_last_30_days} CVE(s) ingested in the last 30 days.
                {!!preview.asset_examples.length && (
                  <div style={{ marginTop: 6 }}>{preview.asset_examples.map(a => <Chip key={a}>{a}</Chip>)}</div>
                )}
                {!!preview.cve_examples.length && (
                  <div style={{ marginTop: 4 }}>{preview.cve_examples.map(c => <Chip key={c} color={T.orange}>{c}</Chip>)}</div>
                )}
              </div>
            )}
          </>
        ) : (
          <div style={{ fontFamily: T.mono, fontSize: 11, color: T.muted }}>Only admins can change this list.</div>
        )}
      </Card>

      {loading ? <LoadingPage message="Loading exclusions…" /> :
       error ? <Empty icon="⚠" message={error} /> :
       !rows.length ? <Empty icon="⊘" message="No exclusions. Every CVE and asset is matched automatically." /> : (
        <Card style={{ padding: 0 }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontFamily: T.head, fontSize: 13 }}>
            <thead>
              <tr style={{ color: T.muted, fontSize: 11, textAlign: 'left' }}>
                {['Keyword', 'Note', 'Assets matched', 'Added', 'Status', ''].map(h => (
                  <th key={h} style={{ padding: '12px 16px', borderBottom: `1px solid ${T.border}`, fontWeight: 600 }}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map(ex => (
                <tr key={ex.id} style={{ borderBottom: `1px solid ${T.border}`, opacity: ex.enabled ? 1 : 0.5 }}>
                  <td style={{ padding: '10px 16px', fontFamily: T.mono, color: T.text }}>{ex.keyword}</td>
                  <td style={{ padding: '10px 16px', color: T.subtle }}>{ex.note || '—'}</td>
                  <td style={{ padding: '10px 16px', color: T.subtle }}>{ex.assets_matched ?? '—'}</td>
                  <td style={{ padding: '10px 16px', color: T.muted, fontSize: 12 }}>
                    {fmt(ex.created_at)}{ex.created_by ? ` · ${ex.created_by}` : ''}
                  </td>
                  <td style={{ padding: '10px 16px', color: ex.enabled ? T.green : T.muted, fontSize: 12 }}>
                    {ex.enabled ? 'Active' : 'Paused'}
                  </td>
                  <td style={{ padding: '10px 16px', textAlign: 'right', whiteSpace: 'nowrap' }}>
                    {isAdmin && (
                      <>
                        <Btn sm onClick={() => toggle(ex)}>{ex.enabled ? 'Pause' : 'Resume'}</Btn>{' '}
                        <Btn sm variant="danger" onClick={() => remove(ex)}>Remove</Btn>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
    </div>
  );
}
