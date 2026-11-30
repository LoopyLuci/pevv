/** Direct sync between two devices over WebRTC, with no server. The codes are read by camera, from an image, or pasted. */
import { useEffect, useRef, useState } from 'react';
import { usePT, type PKey } from '../i18n';
import { DirectLink, SdpCollector, loadStunUrl, sdpFrames, type P2pDeps, type P2pPhase, type P2pSnapshot } from '../host/webrtc';
import { adoptRemote, reconcileRemote, unlockedVaultKey, usePevv } from '../store';
import { btn, btnDanger, btnPrimary, input, label } from './common';
import { FrameReel, QrImagesLoad, Scanner } from './QrShare';

type Role = 'start' | 'join';
type Count = { got: number; need: number };

const TERMINAL: ReadonlySet<P2pPhase> = new Set<P2pPhase>(['done', 'failed', 'cancelled']);

const PHASE_KEY: Record<P2pPhase, PKey> = {
  gathering: 'p2pGathering', 'offer-ready': 'p2pOfferReady', 'answer-ready': 'p2pAnswerReady', connecting: 'p2pConnecting',
  verifying: 'p2pVerifying', words: 'p2pWordsPhase', sending: 'p2pSending', receiving: 'p2pReceiving', merging: 'p2pMerging',
  done: 'p2pDone', failed: 'p2pFailed', cancelled: 'p2pCancelled',
};

const ERR_KEY: Partial<Record<string, PKey>> = {
  'needs-unlock': 'p2pErrUnlock', 'no-webrtc': 'p2pErrNoWebRtc', 'no-network': 'p2pErrNoNetwork', 'bad-code': 'p2pErrBadCode',
  'proof-failed': 'p2pErrProof', declined: 'p2pErrDeclined', 'peer-declined': 'p2pErrDeclined', stalled: 'p2pErrTimeout', timeout: 'p2pErrTimeout',
  'bad-file': 'p2pErrFile', 'hash-mismatch': 'p2pErrFile', 'bad-chunk': 'p2pErrFile', refused: 'p2pErrMerge', 'merge-failed': 'p2pErrMerge',
  'no-vault': 'p2pErrNoVault', closed: 'p2pErrLink', 'connection-failed': 'p2pErrLink',
};

const codeOf = (e: unknown): string => (e as Error).message;

/** The vault side of a link. A device with a vault merges the other file as a peer copy; an empty one adopts it. */
function linkDeps(onChange: (s: P2pSnapshot) => void): P2pDeps {
  return {
    localFile: () => usePevv.getState().file,
    vaultKey: () => unlockedVaultKey(),
    merge: (remote) => (usePevv.getState().file ? reconcileRemote(remote, 'peer') : adoptRemote(remote)),
    stun: loadStunUrl(),
    onChange,
  };
}

/** Reads the other device's codes: the camera, saved images, or pasted text. Every route feeds the same collector. */
function CodeReader({ feed, count }: { feed: (raw: string) => Promise<void>; count: Count | null }) {
  const { t } = usePT();
  const [camera, setCamera] = useState(false);
  const [camError, setCamError] = useState(false);
  const [pasted, setPasted] = useState('');
  return (
    <div className="flex flex-col gap-2 rounded-md border border-cyan-500/30 p-2" data-testid="pevv-p2p-reader">
      <p className="text-xs text-ink-secondary">{t('p2pReadHint')}</p>
      {count && <p className="font-mono text-xs text-cyan-100" data-testid="pevv-p2p-count">{t('qrFrame', { i: count.got, n: count.need })}</p>}
      {camera ? (
        <Scanner sink={feed} onProgress={() => undefined} onCameraError={() => { setCamError(true); setCamera(false); }} onDone={() => setCamera(false)} />
      ) : (
        <button type="button" className={`${btnPrimary} min-h-11`} onClick={() => { setCamError(false); setCamera(true); }} data-testid="pevv-p2p-camera">{t('p2pScanCamera')}</button>
      )}
      {camError && <p className="text-xs text-accent-gold">{t('qrCameraOff')}</p>}
      <QrImagesLoad testId="pevv-p2p-files" onTexts={async (texts) => { for (const text of texts) await feed(text); }} />
      <label className={label}>
        {t('p2pPasteLabel')}
        <textarea className={`${input} h-20 py-1 font-mono text-xs`} value={pasted} onChange={(e) => setPasted(e.target.value)} data-testid="pevv-p2p-paste" />
      </label>
      <button type="button" className={btn} disabled={!pasted.trim()} onClick={() => void feed(pasted)} data-testid="pevv-p2p-paste-use">{t('p2pPasteUse')}</button>
    </div>
  );
}

/** Direct sync card: "Start (show code)" shows the first code; "Join (scan code)" reads it and shows the answer. */
export function DirectSyncBox() {
  const { t } = usePT();
  const [role, setRole] = useState<Role | null>(null);
  const [snap, setSnap] = useState<P2pSnapshot | null>(null);
  const [codes, setCodes] = useState<string[]>([]);
  const [reading, setReading] = useState(false);
  const [count, setCount] = useState<Count | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [answered, setAnswered] = useState(false);
  const [copied, setCopied] = useState(false);
  const link = useRef<DirectLink | null>(null);
  const collector = useRef<SdpCollector | null>(null);
  const taken = useRef(false);
  // Bumped on every reset, so a late step from an old attempt is stopped instead of shown.
  const gen = useRef(0);

  useEffect(() => () => {
    gen.current++;
    link.current?.cancel();
  }, []);

  const track = (g: number) => (s: P2pSnapshot) => { if (g === gen.current) setSnap(s); };

  const reset = () => {
    gen.current++;
    link.current?.cancel();
    link.current = null;
    collector.current = null;
    taken.current = false;
    setRole(null);
    setSnap(null);
    setCodes([]);
    setReading(false);
    setCount(null);
    setErr(null);
    setAnswered(false);
    setCopied(false);
  };

  const begin = async (next: Role) => {
    reset();
    const g = gen.current;
    setRole(next);
    collector.current = new SdpCollector();
    if (next === 'join') {
      setReading(true);
      return;
    }
    try {
      const l = await DirectLink.offer(linkDeps(track(g)));
      if (g !== gen.current) { l.cancel(); return; }
      link.current = l;
      setCodes(await sdpFrames(l.sdp));
      setReading(true);
    } catch (e) {
      if (g === gen.current) setErr(codeOf(e));
    }
  };

  const feed = async (raw: string): Promise<void> => {
    const c = collector.current;
    const g = gen.current;
    if (!c || taken.current) return;
    try {
      const r = await c.feed(raw);
      if (!r || taken.current || g !== gen.current) return;
      setCount({ got: r.got, need: r.need });
      if (!r.sdp) return;
      taken.current = true;
      setReading(false);
      if (role === 'start') {
        await link.current?.acceptAnswer(r.sdp);
        setCodes([]);
        return;
      }
      const l = await DirectLink.answer(linkDeps(track(g)), r.sdp);
      if (g !== gen.current) { l.cancel(); return; }
      link.current = l;
      setCodes(await sdpFrames(l.sdp));
    } catch (e) {
      if (g === gen.current) setErr(codeOf(e));
    }
  };

  const answerWords = (match: boolean) => {
    setAnswered(true);
    link.current?.confirmWords(match);
  };

  const stop = () => {
    if (link.current) link.current.cancel();
    else reset();
  };

  const copyCodes = async () => {
    try {
      await navigator.clipboard.writeText(codes.join('\n'));
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };

  const errText = (code: string) => {
    const key = ERR_KEY[code];
    return key ? t(key) : t('p2pErrGeneric', { code });
  };

  const finished = snap ? TERMINAL.has(snap.phase) : false;
  const errCode = err ?? (snap?.phase === 'failed' ? snap.error : null);
  const status = snap ? PHASE_KEY[snap.phase] : role === 'start' && !err ? 'p2pGathering' : null;
  const showCodes = codes.length > 0 && (snap?.phase === 'offer-ready' || snap?.phase === 'answer-ready');
  const showProgress = !!snap && snap.total > 0 && (snap.phase === 'sending' || snap.phase === 'receiving');
  const pct = snap && snap.total > 0 ? Math.min(100, Math.round((snap.sent / snap.total) * 100)) : 0;

  return (
    <div className="rounded-md border border-cyan-500/30 bg-cyan-500/5 p-3" data-testid="pevv-p2p-box">
      <h3 className="text-sm font-medium text-cyan-50">{t('p2pTitle')}</h3>
      <p className="mt-1 text-xs text-ink-secondary">{t('p2pIntro')}</p>
      {!role ? (
        <div className="mt-2 flex flex-wrap gap-2">
          <button type="button" className={`${btnPrimary} min-h-11`} onClick={() => void begin('start')} data-testid="pevv-p2p-start">{t('p2pStart')}</button>
          <button type="button" className={`${btn} min-h-11`} onClick={() => void begin('join')} data-testid="pevv-p2p-join">{t('p2pJoin')}</button>
        </div>
      ) : (
        <div className="mt-2 flex flex-col gap-2" data-testid="pevv-p2p-flow">
          {showCodes && (
            <div className="flex flex-col items-center gap-2">
              <p className="text-xs text-ink-secondary">{role === 'start' ? t('p2pOfferHint') : t('p2pAnswerHint')}</p>
              <FrameReel frames={codes} kind="pair" />
              <button type="button" className={btn} onClick={() => void copyCodes()} data-testid="pevv-p2p-copy">{copied ? t('p2pCopied') : t('p2pCopyText')}</button>
            </div>
          )}
          {reading && <CodeReader feed={feed} count={count} />}
          {snap?.phase === 'words' && snap.words && (
            <div className="flex flex-col gap-2 rounded-md border border-accent-cyan/40 p-2" data-testid="pevv-p2p-words">
              <h4 className="text-xs font-medium text-cyan-50">{t('p2pWordsTitle')}</h4>
              <p className="text-xs text-ink-secondary">{t('p2pWordsHint')}</p>
              <ol className="grid grid-cols-2 gap-1 font-mono text-sm text-cyan-100 sm:grid-cols-3" data-testid="pevv-p2p-word-list">
                {snap.words.map((w, i) => <li key={i}>{w}</li>)}
              </ol>
              {answered ? <p className="text-xs text-cyan-100">{t('p2pWordsWaitOther')}</p> : (
                <div className="flex flex-wrap gap-2">
                  <button type="button" className={`${btnPrimary} min-h-11`} onClick={() => answerWords(true)} data-testid="pevv-p2p-match">{t('p2pWordsMatch')}</button>
                  <button type="button" className={`${btnDanger} min-h-11`} onClick={() => answerWords(false)} data-testid="pevv-p2p-differ">{t('p2pWordsDiffer')}</button>
                </div>
              )}
            </div>
          )}
          {showProgress && (
            <div className="h-2 overflow-hidden rounded-full bg-space-surface" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={pct} data-testid="pevv-p2p-progress">
              <div className="h-full bg-accent-cyan transition-[width] duration-500" style={{ width: `${pct}%` }} />
            </div>
          )}
          {status && <p className="text-xs text-cyan-100" data-testid="pevv-p2p-status">{t(status)}</p>}
          {errCode && <p role="alert" className="rounded border border-accent-red/40 bg-accent-red/10 px-2 py-1 text-xs text-red-200" data-testid="pevv-p2p-error">{errText(errCode)}</p>}
          <div className="flex flex-wrap gap-2">
            {!finished && <button type="button" className={`${btn} min-h-11`} onClick={stop} data-testid="pevv-p2p-cancel">{t('p2pCancel')}</button>}
            {(finished || errCode) && <button type="button" className={`${btn} min-h-11`} onClick={reset} data-testid="pevv-p2p-reset">{t('p2pReset')}</button>}
          </div>
        </div>
      )}
    </div>
  );
}
