import { useEffect, useRef, useState, type ComponentType, type ReactNode, type Ref } from 'react';
import { ChevronDown, Keyboard, LogOut, Menu, Pause, Play, RefreshCw, Search, ShieldCheck, X } from 'lucide-react';
import { timeZone, timeZoneLabel } from '../lib/time';
import type { AuthConfig, User } from '../types';
import { roleNames } from './Badges';
import { Logo } from './Logo';

export interface NavItem<Id extends string> {
  id: Id;
  label: string;
  icon: ComponentType<{ className?: string }>;
  group?: string;
  /** Something that waits for this person, such as requests to decide. */
  count?: number;
}

interface SidebarProps<Id extends string> {
  items: NavItem<Id>[];
  active: Id | null;
  open: boolean;
  orgName: string;
  residency: string;
  version: string;
  navRef: Ref<HTMLElement>;
  onSelect: (id: Id) => void;
  onClose: () => void;
}

/** The pages, grouped by what people come to do. On a phone it slides over the page. */
export function Sidebar<Id extends string>({ items, active, open, orgName, residency, version, navRef, onSelect, onClose }: SidebarProps<Id>) {
  const groups = [...new Set(items.map((item) => item.group ?? ''))];
  return (
    <>
      {open && <div className="fixed inset-0 z-40 bg-slate-950/50 lg:hidden" aria-hidden="true" onClick={onClose} />}
      <aside
        ref={navRef}
        id="console-navigation"
        className={`${open ? 'fixed inset-y-0 left-0 z-50 flex w-72 max-w-[85vw]' : 'hidden'} flex-col border-r border-slate-200 bg-white lg:sticky lg:top-0 lg:flex lg:h-screen lg:w-auto`}
      >
        <div className="flex h-14 shrink-0 items-center justify-between border-b border-slate-200 px-5">
          <Logo />
          {open && (
            <button type="button" onClick={onClose} aria-label="Close navigation" className="-mr-2 cursor-pointer rounded-lg p-2.5 text-slate-600 hover:bg-slate-100 lg:hidden">
              <X className="h-5 w-5" />
            </button>
          )}
        </div>
        <nav aria-label="Pages" className="flex-1 overflow-y-auto px-3 py-4">
          {groups.map((group) => (
            <div key={group} className="mb-5 last:mb-0">
              {group && <div className="mb-1 px-2.5 text-2xs font-medium text-slate-500">{group}</div>}
              <ul className="space-y-0.5">
                {items
                  .filter((item) => (item.group ?? '') === group)
                  .map((item) => {
                    const Icon = item.icon;
                    const current = active === item.id;
                    return (
                      <li key={item.id}>
                        <button
                          type="button"
                          aria-current={current ? 'page' : undefined}
                          onClick={() => onSelect(item.id)}
                          className={`flex w-full cursor-pointer items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-sm transition-colors ${
                            current ? 'bg-teal-50 text-teal-900' : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
                          }`}
                        >
                          <Icon className={`h-4 w-4 shrink-0 ${current ? 'text-teal-800' : 'text-slate-500'}`} />
                          <span className="flex-1 truncate">{item.label}</span>
                          {item.count !== undefined && item.count > 0 && (
                            <span className={`text-xs font-medium tabular-nums ${current ? 'text-teal-900' : 'text-slate-600'}`}>{item.count}</span>
                          )}
                        </button>
                      </li>
                    );
                  })}
              </ul>
            </div>
          ))}
        </nav>
        <dl className="shrink-0 space-y-2.5 border-t border-slate-200 px-5 py-4 text-2xs">
          <div>
            <dt className="text-slate-500">Organisation</dt>
            <dd className="mt-0.5 font-medium text-slate-800">{orgName}</dd>
          </div>
          <div>
            <dt className="text-slate-500">Data location</dt>
            <dd className="mt-0.5 font-medium text-slate-800">{residency}</dd>
          </div>
          <div className="flex justify-between gap-3 text-slate-500">
            <dd title={timeZone()}>Times in {timeZoneLabel()}</dd>
            <dd>
              <a href="/api/v1/licences" target="_blank" rel="noreferrer" title="Licences of the software inside Sliprail" className="underline-offset-2 hover:underline">
                Version {version}
              </a>
            </dd>
          </div>
        </dl>
      </aside>
    </>
  );
}

interface TopBarProps {
  user: User;
  config: AuthConfig;
  live: boolean;
  refreshing: boolean;
  navOpen: boolean;
  waiting: boolean;
  onOpenNav: () => void;
  onSearch: () => void;
  onToggleLive: () => void;
  onRefresh: () => void;
  onSwitchPerson: (email: string) => void;
  onSecurity: () => void;
  onShortcuts: () => void;
  onSignOut: () => void;
}

const iconButton = 'inline-flex h-9 w-9 cursor-pointer items-center justify-center rounded-lg text-slate-600 transition-colors hover:bg-slate-100 hover:text-slate-900';

export function TopBar(props: TopBarProps) {
  const { user, config, live, refreshing, navOpen, waiting } = props;
  return (
    <header className="sticky top-0 z-30 flex h-14 shrink-0 items-center gap-2 border-b border-slate-200 bg-white px-3 sm:px-6 lg:px-8">
      <button
        type="button"
        onClick={props.onOpenNav}
        aria-label="Open navigation"
        aria-expanded={navOpen}
        aria-controls="console-navigation"
        className={`${iconButton} relative -ml-1 lg:hidden`}
      >
        <Menu className="h-5 w-5" />
        {waiting && <span className="absolute right-1.5 top-1.5 h-2 w-2 rounded-full bg-amber-500" />}
      </button>
      <span className="flex lg:hidden">
        <Logo />
      </span>

      <button
        type="button"
        onClick={props.onSearch}
        title="Search pages, targets, and your access (Cmd+K or Ctrl+K)"
        className="ml-auto inline-flex h-9 cursor-pointer items-center gap-2 rounded-lg px-2.5 text-sm text-slate-600 transition-colors hover:border-slate-400 sm:border sm:border-slate-300 sm:bg-white lg:ml-0 lg:w-80"
      >
        <Search className="h-4 w-4 shrink-0" />
        <span className="hidden whitespace-nowrap sm:inline">Search or go to</span>
        <kbd className="ml-auto hidden rounded-md border border-slate-200 bg-slate-50 px-1.5 font-sans text-2xs text-slate-500 lg:inline">Ctrl K</kbd>
      </button>

      <div className="flex items-center gap-1 lg:ml-auto">
        {config.demo_mode && config.demo_personas && (
          <label className="mr-2 hidden items-center gap-2 whitespace-nowrap text-xs text-slate-600 md:flex">
            <span className="hidden xl:inline">Demo: view as</span>
            <select
              aria-label="Demo: view as"
              value={user.email}
              onChange={(e) => props.onSwitchPerson(e.target.value)}
              className="h-9 rounded-lg border border-slate-300 bg-white px-2 text-xs text-slate-900"
            >
              {config.demo_personas.map((p) => (
                <option key={p.email} value={p.email}>
                  {p.display_name}, {roleNames[p.role]?.toLowerCase() ?? p.role}
                </option>
              ))}
            </select>
          </label>
        )}
        <button
          type="button"
          onClick={props.onToggleLive}
          aria-pressed={live}
          title={live ? 'This page updates every 10 seconds. Select to pause.' : 'Updates are paused. Select to resume.'}
          className="hidden h-9 cursor-pointer items-center gap-2 rounded-lg px-2.5 text-xs text-slate-600 transition-colors hover:bg-slate-100 hover:text-slate-900 sm:inline-flex"
        >
          {live ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
          {live ? 'Live' : 'Paused'}
        </button>
        <button type="button" onClick={props.onRefresh} aria-label="Refresh now" title="Refresh now" className={`${iconButton} hidden sm:inline-flex`}>
          <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />
        </button>
        <AccountMenu {...props} />
      </div>
    </header>
  );
}

function AccountMenu({ user, config, onSwitchPerson, onSecurity, onShortcuts, onSignOut }: TopBarProps) {
  const [open, setOpen] = useState(false);
  const boxRef = useRef<HTMLDivElement | null>(null);
  const buttonRef = useRef<HTMLButtonElement | null>(null);
  const needsMFA = user.auth_provider === 'local' && !user.totp_enabled;

  useEffect(() => {
    if (!open) return;
    boxRef.current?.querySelector<HTMLElement>('[role="menuitem"]')?.focus();
    const onPointerDown = (e: PointerEvent) => {
      if (!boxRef.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('pointerdown', onPointerDown);
    return () => document.removeEventListener('pointerdown', onPointerDown);
  }, [open]);

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (!open) return;
    if (e.key === 'Escape') {
      e.stopPropagation();
      setOpen(false);
      buttonRef.current?.focus();
      return;
    }
    if (e.key === 'Tab') setOpen(false);
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    e.preventDefault();
    const entries = [...(boxRef.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? [])];
    const at = entries.indexOf(document.activeElement as HTMLElement);
    entries[(at + (e.key === 'ArrowDown' ? 1 : -1) + entries.length) % entries.length]?.focus();
  };

  const entry = (icon: ReactNode, label: string, action: () => void, note?: string) => (
    <button
      type="button"
      role="menuitem"
      onClick={() => {
        setOpen(false);
        action();
      }}
      className="flex w-full cursor-pointer items-center gap-2.5 px-3.5 py-2 text-left text-sm text-slate-800 hover:bg-slate-100 focus-visible:bg-slate-100"
    >
      <span className="text-slate-500">{icon}</span>
      {label}
      {note && <span className="ml-auto text-2xs text-amber-800">{note}</span>}
    </button>
  );

  return (
    <div ref={boxRef} className="relative" onKeyDown={onKeyDown}>
      <button
        ref={buttonRef}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className="relative inline-flex h-9 cursor-pointer items-center gap-2 rounded-lg pl-1.5 pr-2 text-left transition-colors hover:bg-slate-100"
      >
        <span aria-hidden="true" className="flex h-7 w-7 items-center justify-center rounded-lg bg-slate-900 text-2xs font-medium text-white">
          {user.display_name
            .split(/\s+/)
            .slice(0, 2)
            .map((part) => part.charAt(0))
            .join('')}
        </span>
        <span className="max-xl:sr-only">
          <span className="sr-only">Account: </span>
          <span className="block text-xs font-medium leading-4 text-slate-900">{user.display_name}</span>
          <span className="block text-2xs leading-4 text-slate-500">{roleNames[user.role]}</span>
        </span>
        <ChevronDown className="h-3.5 w-3.5 text-slate-500" />
      </button>
      {open && (
        <div role="menu" aria-label="Account" className="absolute right-0 top-11 z-40 w-64 overflow-hidden rounded-xl bg-white py-1.5 shadow-lg">
          <div className="border-b border-slate-200 px-3.5 pb-2.5 pt-1.5">
            <div className="truncate text-sm font-medium text-slate-900">{user.display_name}</div>
            <div className="truncate text-xs text-slate-500">{user.email}</div>
          </div>
          {config.demo_mode && config.demo_personas && (
            <label className="block border-b border-slate-200 px-3.5 py-2.5 text-xs text-slate-600 md:hidden">
              Demo: view as
              <select value={user.email} onChange={(e) => onSwitchPerson(e.target.value)} className="mt-1 h-9 w-full rounded-lg border border-slate-300 bg-white px-2 text-sm text-slate-900">
                {config.demo_personas.map((p) => (
                  <option key={p.email} value={p.email}>
                    {p.display_name}, {roleNames[p.role]?.toLowerCase() ?? p.role}
                  </option>
                ))}
              </select>
            </label>
          )}
          <div className="pt-1.5">
            {entry(<ShieldCheck className="h-4 w-4" />, user.auth_provider === 'local' ? 'Password and MFA' : 'Sign-in sessions', onSecurity, needsMFA ? 'MFA is off' : undefined)}
            {entry(<Keyboard className="h-4 w-4" />, 'Keyboard shortcuts', onShortcuts)}
            {entry(<LogOut className="h-4 w-4" />, 'Sign out', onSignOut)}
          </div>
        </div>
      )}
    </div>
  );
}
