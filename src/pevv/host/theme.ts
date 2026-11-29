/**
 * The colour theme PEVV shows: follow the system, or force light or dark. Saved on this device only
 * (it is a display choice, not a vault setting). The page gets `data-theme="light|dark"` on <html>; the palette
 * lives in src/styles/globals.css. QR codes ignore it: they are always drawn black on white.
 */
import { create } from 'zustand';
import { persist } from 'zustand/middleware';

export type ThemeChoice = 'system' | 'light' | 'dark';
export const THEME_CHOICES: readonly ThemeChoice[] = ['system', 'light', 'dark'];

export function asTheme(v: unknown): ThemeChoice {
  return typeof v === 'string' && (THEME_CHOICES as readonly string[]).includes(v) ? (v as ThemeChoice) : 'system';
}

/** What the page really shows for a choice, given whether the system prefers dark. */
export function resolveTheme(choice: ThemeChoice, systemDark: boolean): 'light' | 'dark' {
  return choice === 'system' ? (systemDark ? 'dark' : 'light') : choice;
}

function systemPrefersDark(): boolean {
  try {
    return typeof matchMedia === 'function' ? matchMedia('(prefers-color-scheme: dark)').matches : true;
  } catch {
    return true;
  }
}

const META_COLOR = { dark: '#070b16', light: '#f4f6fb' } as const;

export function applyTheme(choice: ThemeChoice): void {
  if (typeof document === 'undefined') return;
  const r = resolveTheme(choice, systemPrefersDark());
  const el = document.documentElement;
  el.dataset.theme = r;
  el.dataset.themeChoice = choice;
  el.style.colorScheme = r;
  el.classList.toggle('dark', r === 'dark');
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', META_COLOR[r]);
}

interface ThemeState {
  theme: ThemeChoice;
  setTheme: (t: ThemeChoice) => void;
}

export const useThemeStore = create<ThemeState>()(
  persist(
    (set) => ({
      theme: 'system',
      setTheme: (t) => {
        const c = asTheme(t);
        applyTheme(c);
        set({ theme: c });
      },
    }),
    {
      name: 'pevv-theme',
      partialize: (s) => ({ theme: s.theme }),
      onRehydrateStorage: () => (state) => { if (state) applyTheme(asTheme(state.theme)); },
    },
  ),
);

let watching = false;

/** Apply the saved theme (call once at start-up) and follow the system while the choice is "system". */
export function initTheme(): void {
  applyTheme(asTheme(useThemeStore.getState().theme));
  if (watching || typeof matchMedia !== 'function') return;
  watching = true;
  try {
    matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
      if (useThemeStore.getState().theme === 'system') applyTheme('system');
    });
  } catch { /* old webview: the theme is applied once at start */ }
}
