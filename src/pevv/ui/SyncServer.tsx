/** "Sync server" setting: the user's own Supabase URL and anon key, entered at runtime (for builds without baked-in config). */
import { useState } from 'react';
import { usePT } from '../i18n';
import { SYNC_URL, clearRuntimeSync, runtimeSync, setRuntimeSync, syncUrl, validateSyncUrl } from '../host/config';
import { btn, input } from './common';

export function SyncServerBox() {
  const { t } = usePT();
  const saved = runtimeSync();
  const [url, setUrl] = useState(saved?.url ?? '');
  const [key, setKey] = useState(saved?.key ?? '');
  const [note, setNote] = useState<string | null>(null);
  const reload = () => globalThis.location?.reload();
  const current = saved ? t('syncServerCustom', { url: saved.url }) : SYNC_URL ? t('syncServerBuilt', { url: syncUrl() }) : t('syncServerNone');
  return (
    <form
      className="flex flex-col gap-2 text-xs text-ink-secondary"
      data-testid="pevv-sync-server"
      onSubmit={(e) => {
        e.preventDefault();
        if (!validateSyncUrl(url)) { setNote(t('syncServerBadUrl')); return; }
        try { setRuntimeSync(url, key); } catch { setNote(t('syncServerBadKey')); return; }
        reload();
      }}
    >
      <span className="font-medium text-cyan-50">{t('syncServerTitle')}</span>
      <span className="text-[0.62rem] text-ink-muted">{t('syncServerHint')}</span>
      <span data-testid="pevv-sync-server-current">{current}</span>
      <label className="flex flex-col gap-1">{t('syncServerUrl')}<input type="url" className={input} value={url} onChange={(e) => setUrl(e.target.value)} autoComplete="off" spellCheck={false} data-testid="pevv-sync-server-url" /></label>
      <label className="flex flex-col gap-1">{t('syncServerKey')}<input type="text" className={input} value={key} onChange={(e) => setKey(e.target.value)} autoComplete="off" spellCheck={false} data-testid="pevv-sync-server-key" /></label>
      <div className="flex flex-wrap gap-2">
        <button type="submit" className={btn} disabled={!url.trim() || !key.trim()} data-testid="pevv-sync-server-save">{t('syncServerSave')}</button>
        {saved && <button type="button" className={btn} onClick={() => { clearRuntimeSync(); reload(); }} data-testid="pevv-sync-server-clear">{t('syncServerClear')}</button>}
      </div>
      {note && <p className="text-accent-gold" role="alert">{note}</p>}
    </form>
  );
}
