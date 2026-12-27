import { Fragment, Suspense, lazy, useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  ClipboardCheck,
  FileCheck2,
  KeyRound,
  LayoutDashboard,
  Lock,
  RefreshCw,
  ScrollText,
  Server,
  Users,
} from 'lucide-react';
import { APIError, UNREACHABLE, api, onUnreachable, type RefreshOptions } from './lib/api';
import { createLatestRequestTracker } from './lib/asyncGuard';
import { readParam, withParam } from './lib/address';
import { describeSignInProblem } from './lib/auth';
import { diskNotice } from './lib/disk';
import { useIdleSignOut } from './lib/idle';
import { setTimeZone } from './lib/time';
import { buildPlaybackDeepLink, formatRemaining, parsePlaybackDeepLink } from './lib/asciicast';
import { isScheduledFutureRequest, requestsToDecide } from './lib/requests';
import { useModalDialog } from './lib/modalA11y';
import { buildPaletteItems, type PaletteAction } from './lib/palette';
import {
  isEditableTarget,
  resolveAllowedTab,
  resolveShortcutAction,
  visibleTabsForRole,
  type ConsoleTab,
} from './lib/shortcuts';
import type {
  AccessAnalytics,
  AccessRequest,
  AuthConfig,
  CredentialMetadata,
  DashboardSummary,
  PAMSession,
  Target,
  User,
} from './types';
import { useActionDialog } from './components/ActionDialog';
import { AccountSecurityModal } from './components/AccountSecurityModal';
import { AnalyticsDigest } from './components/AnalyticsDigest';
import { AuditView } from './components/AuditView';
import { LogoMark } from './components/Logo';
import { PageHeader } from './components/PageHeader';
import { Sidebar, TopBar, type NavItem } from './components/AppShell';
import { CommandPaletteModal } from './components/CommandPaletteModal';
import { ComplianceView } from './components/ComplianceView';
import { Figure, Figures } from './components/Figures';
import { Dialog } from './components/Dialog';
import { Notice } from './components/Notice';
import { IdleWarning } from './components/IdleWarning';
import { LoginView } from './components/LoginView';
import { RequestsView } from './components/RequestsView';
import { SetupSteps } from './components/SetupSteps';
import { SessionsView } from './components/SessionsView';
import { TargetsView } from './components/TargetsView';
import { UsersView } from './components/UsersView';
import { VaultView } from './components/VaultView';

const TerminalView = lazy(() => import('./components/TerminalView').then((m) => ({ default: m.TerminalView })));
const RDPConsoleView = lazy(() => import('./components/RDPConsoleView').then((m) => ({ default: m.RDPConsoleView })));
const PlaybackView = lazy(() => import('./components/PlaybackView').then((m) => ({ default: m.PlaybackView })));
const SpectatorView = lazy(() => import('./components/SpectatorView').then((m) => ({ default: m.SpectatorView })));

type Tab = ConsoleTab;

const VALID_TABS: readonly Tab[] = ['overview', 'targets', 'requests', 'sessions', 'vault', 'users', 'audit', 'compliance'];

const tabFromAddress = () => readParam<Tab>(window.location.search, 'tab', 'overview', VALID_TABS);

/** Puts a page into the address, so that Back, a reload, and a shared link work. */
function goTo(tab: Tab, playback?: { sessionId: string; seekSeconds?: number }, filter = '') {
  const next = playback ? buildPlaybackDeepLink('', playback.sessionId, playback.seekSeconds ?? 0) : `/${withParam('', 'tab', tab, 'overview')}${filter}`;
  if (next !== window.location.pathname + window.location.search) window.history.pushState(null, '', next);
}

export function App() {
  const [authCfg, setAuthCfg] = useState<AuthConfig | null>(null);
  const [user, setUser] = useState<User | null>(null);
  const [booting, setBooting] = useState(true);
  const [bootError, setBootError] = useState('');
  const [tab, setTab] = useState<Tab>(tabFromAddress);

  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [analytics, setAnalytics] = useState<AccessAnalytics | null>(null);
  const [targets, setTargets] = useState<Target[]>([]);
  const [credentials, setCredentials] = useState<CredentialMetadata[]>([]);
  const [requests, setRequests] = useState<AccessRequest[]>([]);
  /** Only the open ones. The pages with long lists ask for their own. */
  const [sessions, setSessions] = useState<PAMSession[]>([]);
  const [refreshed, setRefreshed] = useState(0);

  const [activeTerminal, setActiveTerminal] = useState<{
    grantId: string;
    targetName: string;
    expiresAt?: string;
  } | null>(null);
  const [activeRDP, setActiveRDP] = useState<{
    grantId: string;
    targetName: string;
    eamTier: 0 | 1 | 2;
    expiresAt?: string;
  } | null>(null);
  const [playbackTarget, setPlaybackTarget] = useState<{ sessionId: string; seekSeconds?: number } | null>(() => {
    try {
      return parsePlaybackDeepLink(window.location.search);
    } catch {
      return null;
    }
  });
  const [watchSessionId, setWatchSessionId] = useState<string | null>(null);
  const [showFreezeModal, setShowFreezeModal] = useState(false);
  const [freezeReason, setFreezeReason] = useState('');
  const [freezeKillActive, setFreezeKillActive] = useState(true);
  const [freezeBlockBG, setFreezeBlockBG] = useState(false);
  const [freezeBusy, setFreezeBusy] = useState(false);
  const [freezeError, setFreezeError] = useState('');
  const [showLiftFreezeModal, setShowLiftFreezeModal] = useState(false);
  const [liftFreezeReason, setLiftFreezeReason] = useState('');
  const [liftFreezeBusy, setLiftFreezeBusy] = useState(false);
  const [liftFreezeError, setLiftFreezeError] = useState('');
  const [showMFAModal, setShowMFAModal] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [showShortcutsModal, setShowShortcutsModal] = useState(false);
  const [showPaletteModal, setShowPaletteModal] = useState(false);
  const [appError, setAppError] = useState('');
  const [signInNotice, setSignInNotice] = useState(() => describeSignInProblem(window.location.search));
  const [navOpen, setNavOpen] = useState(false);
  const [visit, setVisit] = useState(0);
  const [requestNotice, setRequestNotice] = useState('');
  const dialog = useActionDialog();
  const liveSession = useRef(false);
  const handleLiveChange = useCallback((live: boolean) => {
    liveSession.current = live;
  }, []);
  const navRef = useModalDialog(navOpen, () => setNavOpen(false));
  const workspaceReqRef = useRef(createLatestRequestTracker());

  useEffect(() => {
    const tracker = workspaceReqRef.current;
    return () => tracker.invalidate();
  }, []);

  // A page that someone opened while Sliprail did not answer is empty. It opens again once Sliprail is back. One that was open before stays,
  // because there can be a form in it.
  const away = useRef(false);
  const openedWhileAway = useRef(false);
  const openedAt = useRef(0);
  const [returns, setReturns] = useState(0);
  useEffect(
    () =>
      onUnreachable(() => {
        if (Date.now() - openedAt.current < 5000) openedWhileAway.current = true; // nobody has filled in much by then
        away.current = true;
        setAppError(`${UNREACHABLE} What you see may be out of date.`);
      }),
    [],
  );
  useEffect(() => {
    openedAt.current = Date.now();
    openedWhileAway.current = away.current;
  }, [tab]);

  const loadWorkspace = useCallback(async (u: User, opts?: RefreshOptions) => {
    const reqToken = workspaceReqRef.current.next();
    setSyncing(true);
    try {
      const [dashRes, analyticsRes, tgtRes, reqRes, sesRes] = await Promise.all([
        api.getDashboard(opts),
        api.getDashboardAnalytics(7, opts).catch(() => null),
        api.listTargets(opts),
        api.listRequests({}, opts),
        api.listSessions({ status: 'active', limit: 1000 }, opts),
      ]);
      if (!workspaceReqRef.current.isLatest(reqToken)) return;
      setSummary(dashRes);
      setAnalytics(analyticsRes ? analyticsRes.analytics : null);
      setTargets(tgtRes.targets);
      setRequests(reqRes.requests);
      setSessions(sesRes.sessions);
      setRefreshed((n) => n + 1);
      if (away.current && openedWhileAway.current) setReturns((n) => n + 1);
      away.current = false;
      openedWhileAway.current = false;
      setAppError('');

      if (u.role === 'admin' || u.role === 'approver' || u.role === 'auditor') {
        try {
          const credRes = await api.listCredentials(opts);
          if (!workspaceReqRef.current.isLatest(reqToken)) return;
          setCredentials(credRes.credentials);
        } catch {
          if (!workspaceReqRef.current.isLatest(reqToken)) return;
          setCredentials([]);
        }
      } else {
        setCredentials([]);
      }
    } catch (err) {
      if (!workspaceReqRef.current.isLatest(reqToken)) return;
      if (err instanceof APIError && err.status === 401) {
        workspaceReqRef.current.invalidate();
        setSignInNotice('Your sign-in has ended. Sign in again to continue.');
        setUser(null);
        setActiveTerminal(null);
        setActiveRDP(null);
        setPlaybackTarget(null);
        setWatchSessionId(null);
        return;
      }
      if (err instanceof APIError && err.message === UNREACHABLE) return; // that is on the page already
      setAppError(err instanceof Error ? err.message : 'This page could not be refreshed. Try again.');
    } finally {
      if (workspaceReqRef.current.isLatest(reqToken)) {
        setSyncing(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!user || !autoRefresh || activeTerminal || activeRDP || playbackTarget || watchSessionId) {
      return;
    }
    const timer = window.setInterval(() => {
      if (!document.hidden) {
        void loadWorkspace(user, { background: true });
      }
    }, 10000);
    return () => window.clearInterval(timer);
  }, [user, autoRefresh, activeTerminal, activeRDP, playbackTarget, watchSessionId, loadWorkspace]);

  const bootConsole = useCallback(async () => {
    setBooting(true);
    setBootError('');
    try {
      const [cfg, me] = await Promise.all([api.getAuthConfig(), api.getMe().catch(() => null)]);
      setTimeZone(cfg.time_zone);
      setAuthCfg(cfg);
      if (me?.user) {
        setUser(me.user);
        setTab((prev) => resolveAllowedTab(prev, me.user.role));
        void loadWorkspace(me.user);
      }
    } catch (err) {
      setBootError(err instanceof Error ? err.message : 'Unable to reach the Sliprail control plane');
    } finally {
      setBooting(false);
    }
  }, [loadWorkspace]);

  useEffect(() => {
    void bootConsole();
  }, [bootConsole]);

  useEffect(() => {
    if (!user) return;
    const visibleTabs = visibleTabsForRole(user.role);

    const onKeyDown = (e: KeyboardEvent) => {
      const action = resolveShortcutAction(e, visibleTabs, {
        interactiveSessionActive: Boolean(activeTerminal || activeRDP),
        editableTarget: isEditableTarget(e.target as HTMLElement | null),
      });
      if (!action) return;
      if (action.type === 'toggle_palette') {
        e.preventDefault();
        setShowPaletteModal((v) => !v);
      } else if (action.type === 'toggle_help') {
        e.preventDefault();
        setShowShortcutsModal((v) => !v);
      } else if (action.type === 'close_overlays') {
        setShowPaletteModal(false);
        setShowShortcutsModal(false);
        setShowFreezeModal(false);
        setShowLiftFreezeModal(false);
        setShowMFAModal(false);
      } else if (action.type === 'refresh') {
        e.preventDefault();
        void loadWorkspace(user);
      } else if (action.type === 'select_tab') {
        e.preventDefault();
        setActiveTerminal(null);
        setActiveRDP(null);
        setPlaybackTarget(null);
        setWatchSessionId(null);
        setTab(action.tab);
        goTo(action.tab);
        void loadWorkspace(user);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [user, activeTerminal, activeRDP, loadWorkspace]);

  const confirmLeavingSession = async () => {
    if (!liveSession.current) return true;
    return dialog.confirm({
      title: 'End this session?',
      description: `You will be disconnected from ${activeTerminal?.targetName ?? activeRDP?.targetName}, and running commands may stop. You can reconnect until your access expires.`,
      confirmLabel: 'End session',
      cancelLabel: 'Keep working',
      tone: 'danger',
    });
  };
  const confirmLeavingRef = useRef(confirmLeavingSession);
  confirmLeavingRef.current = confirmLeavingSession;

  // Back and Forward. A page is drawn again, because its filters come from the address too.
  useEffect(() => {
    if (!user) return;
    const onPopState = async () => {
      if (!(await confirmLeavingRef.current())) {
        goTo('sessions');
        return;
      }
      setActiveTerminal(null);
      setActiveRDP(null);
      setWatchSessionId(null);
      setTab(resolveAllowedTab(tabFromAddress(), user.role));
      setPlaybackTarget(parsePlaybackDeepLink(window.location.search));
      setVisit((n) => n + 1);
      void loadWorkspace(user);
    };
    const listener = () => void onPopState();
    window.addEventListener('popstate', listener);
    return () => window.removeEventListener('popstate', listener);
  }, [user, loadWorkspace]);

  // The reason why a sign-in failed is only for now, not for a reload or a bookmark.
  useEffect(() => {
    window.history.replaceState(null, '', window.location.pathname + withParam(window.location.search, 'signin', '', ''));
  }, []);

  const handleLoggedIn = (u: User, stay = false) => {
    setSignInNotice('');
    setNavOpen(false);
    setUser(u);
    setActiveTerminal(null);
    setActiveRDP(null);
    setWatchSessionId(null);
    // Someone who followed a link and had to sign in still gets to that page.
    setPlaybackTarget(stay ? parsePlaybackDeepLink(window.location.search) : null);
    setTab(stay ? resolveAllowedTab(tabFromAddress(), u.role) : 'overview');
    if (!stay) goTo('overview');
    void loadWorkspace(u);
  };

  const handleDemoSwitch = async (email: string) => {
    setAppError('');
    try {
      const res = await api.loginDemo(email);
      handleLoggedIn(res.user);
    } catch (err) {
      setAppError(err instanceof Error ? err.message : 'Could not switch to that person.');
    }
  };

  const handleLogout = async (reason?: 'idle') => {
    workspaceReqRef.current.invalidate();
    setAppError('');
    setNavOpen(false);
    setSignInNotice(reason === 'idle' ? 'You were signed out because there was no activity.' : '');
    if (reason !== 'idle') goTo('overview');
    try {
      await api.logout(reason);
    } catch {
      // Clear local session state even if network logout failed.
    }
    setUser(null);
    setSummary(null);
    setAnalytics(null);
    setTargets([]);
    setCredentials([]);
    setRequests([]);
    setSessions([]);
    setActiveTerminal(null);
    setActiveRDP(null);
    setPlaybackTarget(null);
    setWatchSessionId(null);
  };

  // Any ordinary request restarts the server's idle timeout.
  const keepSignedIn = async () => {
    try {
      await api.getMe();
    } catch (err) {
      // The server already ended this sign-in, so do not leave privileged data on screen.
      if (err instanceof APIError && err.status === 401) await handleLogout('idle');
    }
  };

  const idleSecondsLeft = useIdleSignOut({
    enabled: Boolean(user),
    timeoutSeconds: authCfg?.idle_timeout_seconds ?? 0,
    onHeartbeat: () => void keepSignedIn(),
    onExpire: () => void handleLogout('idle'),
  });

  // The navigation drawer only exists on narrow screens, so close it when the window widens.
  useEffect(() => {
    if (!navOpen) return;
    const wide = window.matchMedia('(min-width: 64rem)');
    const onChange = () => wide.matches && setNavOpen(false);
    wide.addEventListener('change', onChange);
    return () => wide.removeEventListener('change', onChange);
  }, [navOpen]);

  const handleEnableFreeze = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user) return;
    setFreezeBusy(true);
    setFreezeError('');
    try {
      await api.enableFreeze({
        reason: freezeReason,
        kill_active_sessions: freezeKillActive,
        block_break_glass: freezeBlockBG,
      });
      setShowFreezeModal(false);
      setFreezeReason('');
      await loadWorkspace(user);
    } catch (err) {
      setFreezeError(err instanceof Error ? err.message : 'Access could not be frozen. Try again.');
    } finally {
      setFreezeBusy(false);
    }
  };

  const openLiftFreezeModal = () => {
    setLiftFreezeError('');
    setLiftFreezeReason('');
    setShowLiftFreezeModal(true);
  };

  const handleLiftFreezeSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user) return;
    setLiftFreezeBusy(true);
    setLiftFreezeError('');
    try {
      await api.liftFreeze(liftFreezeReason);
      setShowLiftFreezeModal(false);
      await loadWorkspace(user);
    } catch (err) {
      setLiftFreezeError(err instanceof Error ? err.message : 'The freeze could not be lifted. Try again.');
    } finally {
      setLiftFreezeBusy(false);
    }
  };

  const openMFAModal = () => {
    if (!user) return;
    setShowMFAModal(true);
  };

  if (booting) {
    return (
      <div role="status" className="flex min-h-screen flex-col items-center justify-center gap-4 text-sm text-slate-600">
        <LogoMark className="h-10 w-10" />
        Loading Sliprail...
      </div>
    );
  }

  if (bootError || !authCfg) {
    return (
      <div className="flex min-h-screen items-center justify-center p-6">
        <div role="alert" className="w-full max-w-md">
          <LogoMark className="h-10 w-10" />
          <h1 className="mt-6 text-xl font-bold text-slate-900">Sliprail is not answering</h1>
          <p className="mt-2 text-sm text-slate-600">{bootError || 'The server did not send its settings.'}</p>
          <button
            type="button"
            onClick={() => void bootConsole()}
            className="btn btn-primary mt-5"
          >
            <RefreshCw className="h-4 w-4" />
            Try again
          </button>
        </div>
      </div>
    );
  }

  if (!user) {
    return <LoginView config={authCfg} notice={signInNotice} onLoggedIn={(u) => handleLoggedIn(u, true)} />;
  }

  const effectiveTab = resolveAllowedTab(tab, user.role);

  const canViewVault = user.role === 'admin' || user.role === 'approver' || user.role === 'auditor';
  const canViewAudit = user.role === 'admin' || user.role === 'approver' || user.role === 'auditor';
  const canViewCompliance = user.role === 'admin' || user.role === 'auditor';

  const pendingCount = summary?.pending_requests ?? 0;
  const navItems = (
    [
      { id: 'overview', label: 'Overview', icon: LayoutDashboard },
      { id: 'targets', label: 'Targets', icon: Server, group: 'Access' },
      { id: 'requests', label: 'Requests', icon: ClipboardCheck, group: 'Access', count: pendingCount },
      { id: 'sessions', label: 'Sessions', icon: Activity, group: 'Access', count: sessions.length },
      { id: 'vault', label: 'Credentials', icon: KeyRound, group: 'Administration', visible: canViewVault },
      { id: 'users', label: 'Users', icon: Users, group: 'Administration', visible: canViewCompliance },
      { id: 'audit', label: 'Audit log', icon: ScrollText, group: 'Assurance', visible: canViewAudit },
      { id: 'compliance', label: 'Compliance', icon: FileCheck2, group: 'Assurance', visible: canViewCompliance },
    ] as (NavItem<Tab> & { visible?: boolean })[]
  ).filter((item) => item.visible !== false);

  // Closing the connection finishes on the server a moment later, so refresh once more to show it as ended.
  const refreshAfterSession = () => {
    void loadWorkspace(user);
    window.setTimeout(() => void loadWorkspace(user, { background: true }), 1500);
  };

  const selectTab = async (next: Tab, filter = '') => {
    const wasLive = liveSession.current;
    setNavOpen(false);
    if (!(await confirmLeavingSession())) return;
    setRequestNotice('');
    setActiveTerminal(null);
    setActiveRDP(null);
    setPlaybackTarget(null);
    setWatchSessionId(null);
    setTab(next);
    goTo(next, undefined, filter);
    if (wasLive) refreshAfterSession();
    else void loadWorkspace(user);
  };

  const openPlayback = (sessionId: string, seekSeconds?: number) => {
    setActiveTerminal(null);
    setWatchSessionId(null);
    setPlaybackTarget({ sessionId, seekSeconds });
    goTo('sessions', { sessionId, seekSeconds });
  };

  const awaitingDecision = requestsToDecide(requests).length;
  const readyToUse = requests.filter(
    (r) =>
      r.status === 'approved' &&
      r.requester_id === user.id &&
      Date.parse(r.expires_at ?? '') > Date.now() &&
      !isScheduledFutureRequest(r, Date.now()),
  );

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[15.5rem_minmax(0,1fr)]">
      <Sidebar
        items={navItems}
        active={activeTerminal || activeRDP || playbackTarget || watchSessionId ? 'sessions' : effectiveTab}
        open={navOpen}
        orgName={authCfg.org_name}
        residency={authCfg.data_residency}
        version={authCfg.version}
        navRef={navRef}
        onSelect={(id) => void selectTab(id)}
        onClose={() => setNavOpen(false)}
      />

      {idleSecondsLeft !== null && idleSecondsLeft > 0 && (
        <IdleWarning
          secondsLeft={idleSecondsLeft}
          liveSessionOpen={Boolean(activeTerminal || activeRDP)}
          onStay={() => void keepSignedIn()}
          onSignOut={() => void handleLogout()}
        />
      )}
      <div className="flex min-w-0 flex-col">
        <TopBar
          user={user}
          config={authCfg}
          live={autoRefresh}
          refreshing={syncing}
          navOpen={navOpen}
          waiting={pendingCount > 0}
          onOpenNav={() => setNavOpen(true)}
          onSearch={() => setShowPaletteModal(true)}
          onToggleLive={() => setAutoRefresh((v) => !v)}
          onRefresh={() => void loadWorkspace(user)}
          onSwitchPerson={(email) => void handleDemoSwitch(email)}
          onSecurity={openMFAModal}
          onShortcuts={() => setShowShortcutsModal(true)}
          onSignOut={() => void handleLogout()}
        />
        <main className="mx-auto w-full min-w-0 max-w-[86rem] flex-1 px-4 py-5 sm:px-6 lg:px-8 lg:py-7">
        {appError && (
          <div className="mb-5">
            <Notice tone="bad" onDismiss={() => setAppError('')}>
              {appError}
            </Notice>
          </div>
        )}
        {summary?.freeze?.frozen && (
          <div role="alert" className="mb-6 flex flex-wrap items-center justify-between gap-x-6 gap-y-3 rounded-xl bg-rose-800 px-5 py-4 text-white">
            <div className="flex min-w-0 items-start gap-3">
              <Lock className="mt-0.5 h-4 w-4 shrink-0 text-rose-200" />
              <div className="min-w-0">
                <p className="text-sm font-medium">
                  All access is frozen{summary.freeze.block_break_glass ? ', including emergency access.' : '. Emergency access still works.'}
                </p>
                <p className="mt-0.5 text-sm text-rose-100">
                  {summary.freeze.reason} <span className="text-rose-200">Set by {summary.freeze.activated_by}</span>
                </p>
              </div>
            </div>
            {user.role === 'admin' && (
              <button
                type="button"
                onClick={openLiftFreezeModal}
                className="btn border-white"
              >
                Lift freeze
              </button>
            )}
          </div>
        )}
        {summary?.disk && (summary.disk.full || user.role === 'admin') && (
          <div className="mb-5">
            <Notice tone={summary.disk.full ? 'bad' : 'warn'}>{diskNotice(summary.disk, user.role === 'admin')}</Notice>
          </div>
        )}
        {summary?.siem?.failing && (summary.siem.required || user.role === 'admin' || user.role === 'auditor') && (
          <div className="mb-5">
            <Notice tone={summary.siem.required ? 'bad' : 'warn'}>
              The audit log does not reach the SIEM{summary.siem.required ? ', so nobody can start a session' : ''}.
              {summary.siem.waiting > 0 && ` ${summary.siem.waiting === 1 ? '1 event is' : `${summary.siem.waiting} events are`} waiting, and Sliprail tries again by itself.`}
              {user.role === 'admin' && ' The reason is under Audit log, SIEM and alerts.'}
            </Notice>
          </div>
        )}
        {activeTerminal ? (
          <Suspense fallback={<div className="p-6 text-sm text-slate-600">Opening the terminal...</div>}>
            <TerminalView
              grantId={activeTerminal.grantId}
              targetName={activeTerminal.targetName}
              expiresAt={activeTerminal.expiresAt}
              onLiveChange={handleLiveChange}
              onBack={() => void selectTab('sessions')}
              onOpenPlayback={openPlayback}
            />
          </Suspense>
        ) : activeRDP ? (
          <Suspense fallback={<div className="p-6 text-sm text-slate-600">Opening the desktop...</div>}>
            <RDPConsoleView
              grantId={activeRDP.grantId}
              targetName={activeRDP.targetName}
              eamTier={activeRDP.eamTier}
              expiresAt={activeRDP.expiresAt}
              onLiveChange={handleLiveChange}
              onBack={() => void selectTab('sessions')}
            />
          </Suspense>
        ) : watchSessionId ? (
          <Suspense fallback={<div className="p-6 text-sm text-slate-600">Opening the session...</div>}>
            <SpectatorView
              sessionId={watchSessionId}
              user={user}
              onBack={() => void selectTab('sessions')}
              onOpenPlayback={openPlayback}
            />
          </Suspense>
        ) : playbackTarget ? (
          <Suspense fallback={<div className="p-6 text-sm text-slate-600">Opening the recording...</div>}>
            <PlaybackView
              sessionId={playbackTarget.sessionId}
              user={user}
              initialSeekSeconds={playbackTarget.seekSeconds}
              onBack={() => void selectTab('sessions')}
            />
          </Suspense>
        ) : (
          <Fragment key={visit}>
            {effectiveTab === 'overview' && summary && (
              <div className="space-y-6">
                <PageHeader title="Overview">
                  {user.role === 'admin' && !summary.freeze?.frozen && (
                    <button
                      type="button"
                      onClick={() => {
                        setFreezeError('');
                        setFreezeReason('');
                        setFreezeKillActive(true);
                        setFreezeBlockBG(false);
                        setShowFreezeModal(true);
                      }}
                      className="btn btn-warn"
                    >
                      <Lock className="h-4 w-4" />
                      Freeze all access
                    </button>
                  )}
                  {!summary.setup && (
                    <button type="button" onClick={() => void selectTab('targets')} className="btn btn-primary">
                      Request access
                    </button>
                  )}
                </PageHeader>

                {summary.setup && (
                  <SetupSteps
                    user={user}
                    progress={summary.setup}
                    strictHostKey={Boolean(summary.strict_host_key)}
                    peopleSignInElsewhere={!authCfg.local_enabled}
                    onOpen={(next) => void selectTab(next)}
                    onTurnOnMFA={() => setShowMFAModal(true)}
                  />
                )}

                {(awaitingDecision > 0 || readyToUse.length > 0 || (summary.unreviewed_break_glass ?? 0) > 0) && (
                  <section aria-label="Next steps" className="divide-y divide-slate-200 rounded-xl border border-slate-200 bg-white">
                    {readyToUse.map((r) => (
                      <NextStep key={r.id} tone="good" action="Connect" onAction={() => void selectTab('requests')}>
                        Your access to <strong className="font-medium text-slate-900">{r.target_name}</strong> is approved. Time left:{' '}
                        {formatRemaining(r.expires_at, Date.now())}
                      </NextStep>
                    ))}
                    {awaitingDecision > 0 && (
                      <NextStep action="Review" onAction={() => void selectTab('requests')}>
                        <strong className="font-medium text-slate-900">
                          {awaitingDecision} {awaitingDecision === 1 ? 'request' : 'requests'}
                        </strong>{' '}
                        {awaitingDecision === 1 ? 'needs' : 'need'} your decision.
                      </NextStep>
                    )}
                    {(summary.unreviewed_break_glass ?? 0) > 0 && (
                      <NextStep tone="bad" action="Review" onAction={() => void selectTab('requests')}>
                        <strong className="font-medium text-slate-900">Emergency access</strong> was used{' '}
                        {summary.unreviewed_break_glass === 1 ? 'once' : `${summary.unreviewed_break_glass} times`} and nobody has reviewed it yet.
                      </NextStep>
                    )}
                  </section>
                )}

                <Figures>
                  <Figure label="Live sessions" value={summary.active_sessions} note={summary.max_concurrent_sessions ? `Limit: ${summary.max_concurrent_sessions}` : 'No limit set'} />
                  <Figure label="Approved access" value={summary.active_grants} note={summary.pending_requests === 1 ? '1 request is waiting' : `${summary.pending_requests || 'No'} requests are waiting`} />
                  <Figure label="Targets" value={summary.total_targets} note={`${summary.tier0_targets} critical (Tier 0)`} />
                  <Figure
                    label="Audit log"
                    value={summary.audit_chain.valid ? 'Intact' : 'Broken'}
                    bad={!summary.audit_chain.valid}
                    note={`${summary.audit_chain.total_events.toLocaleString('en-AU')} events checked`}
                  />
                </Figures>

                {analytics && <AnalyticsDigest analytics={analytics} onJumpToRequests={() => void selectTab('requests')} onJumpToAlerts={user.role === 'operator' ? undefined : () => void selectTab('sessions', '&alerts=yes')} />}

                {authCfg.demo_mode && (
                  <section className="border-t border-slate-200 pt-6">
                    <h2 className="text-base font-medium text-slate-900">Try the demo</h2>
                    <ol className="mt-3 max-w-2xl list-decimal space-y-1.5 pl-5 text-sm text-slate-600 marker:text-slate-500">
                      <li>As Alice, open <strong className="font-medium text-slate-800">Targets</strong> and request access to <code className="font-mono text-xs">syd-prod-bastion-01</code>.</li>
                      <li>Switch to Bob at the top of the page, open <strong className="font-medium text-slate-800">Requests</strong>, and approve it.</li>
                      <li>Switch back to Alice, select <strong className="font-medium text-slate-800">Open terminal</strong>, and run a few commands.</li>
                      <li>As Bob, end the session from <strong className="font-medium text-slate-800">Sessions</strong>, or let Alice finish and play back the recording.</li>
                      <li>As Dave, check the audit log for tampering and open the evidence report under <strong className="font-medium text-slate-800">Compliance</strong>.</li>
                    </ol>
                  </section>
                )}
              </div>
            )}

            {effectiveTab === 'targets' && (
              <TargetsView
                user={user}
                targets={targets}
                credentials={credentials}
                sessions={sessions}
                ticketPattern={authCfg.ticket_pattern}
                strictHostKey={Boolean(summary?.strict_host_key)}
                onRefresh={() => void loadWorkspace(user)}
                onRequestSubmitted={(req) => {
                  setRequestNotice(
                    req.status === 'approved'
                      ? `You have access to ${req.target_name}. Connect from the list below.`
                      : 'Request sent. An approver needs to review it before you can connect.',
                  );
                  setTab('requests');
                  goTo('requests');
                }}
              />
            )}

            {effectiveTab === 'requests' && (
              <RequestsView
                user={user}
                allowSelfApproval={authCfg.allow_self_approval}
                rdpGuacdEnabled={Boolean(authCfg.rdp_guacd_enabled)}
                rdpTicketEnabled={Boolean(authCfg.rdp_ticket_enabled)}
                sshBastionEnabled={Boolean(authCfg.ssh_bastion_enabled)}
                refreshed={refreshed}
                targets={targets}
                initialNotice={requestNotice}
                onRefresh={() => void loadWorkspace(user)}
                onOpenSSH={(req) =>
                  setActiveTerminal({
                    grantId: req.id,
                    targetName: req.target_name,
                    expiresAt: req.expires_at,
                  })
                }
                onOpenRDP={(req) =>
                  setActiveRDP({
                    grantId: req.id,
                    targetName: req.target_name,
                    eamTier: req.target_eam_tier,
                    expiresAt: req.expires_at,
                  })
                }
              />
            )}

            {effectiveTab === 'sessions' && (
              <SessionsView
                user={user}
                refreshed={refreshed}
                onRefresh={() => void loadWorkspace(user)}
                onOpenPlayback={openPlayback}
                onWatchLive={(sid) => setWatchSessionId(sid)}
              />
            )}

            {effectiveTab === 'vault' && canViewVault && (
              <VaultView
                key={returns}
                user={user}
                credentials={credentials}
                credentialMaxAgeDays={authCfg.credential_max_age_days ?? 90}
                onRefresh={() => void loadWorkspace(user)}
              />
            )}

            {effectiveTab === 'users' && canViewCompliance && <UsersView key={returns} currentUser={user} localAccounts={authCfg?.local_enabled ?? true} provider={authCfg?.oidc_provider} />}

            {effectiveTab === 'audit' && canViewAudit && <AuditView key={returns} user={user} />}

            {effectiveTab === 'compliance' && canViewCompliance && <ComplianceView key={returns} />}
          </Fragment>
        )}
      </main>
      </div>
      {showFreezeModal && (
        <Dialog title="Freeze all access" onClose={() => setShowFreezeModal(false)}>
          <form onSubmit={handleEnableFreeze} className="space-y-4">
            <p className="text-sm text-slate-700">Nobody can start a session until an administrator lifts the freeze. Use it to contain an incident.</p>
            <label className="block">
              <span className="field-label">Reason</span>
              <textarea required minLength={5} rows={3} value={freezeReason} onChange={(e) => setFreezeReason(e.target.value)} placeholder="Containing INC-2026-9901" className="field h-auto w-full py-2" />
            </label>
            <div className="space-y-2.5">
              <label className="flex cursor-pointer items-center gap-2 text-sm text-slate-800">
                <input type="checkbox" checked={freezeKillActive} onChange={(e) => setFreezeKillActive(e.target.checked)} />
                End every open session now
              </label>
              <label className="flex cursor-pointer items-center gap-2 text-sm text-slate-800">
                <input type="checkbox" checked={freezeBlockBG} onChange={(e) => setFreezeBlockBG(e.target.checked)} />
                Also block emergency access
              </label>
            </div>
            {freezeError && (
              <p role="alert" className="text-sm text-rose-700">
                {freezeError}
              </p>
            )}
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setShowFreezeModal(false)} className="btn">
                Cancel
              </button>
              <button type="submit" disabled={freezeBusy} className="btn btn-danger">
                {freezeBusy ? 'Freezing...' : 'Freeze access'}
              </button>
            </div>
          </form>
        </Dialog>
      )}
      {showLiftFreezeModal && (
        <Dialog title="Lift the freeze" onClose={() => setShowLiftFreezeModal(false)}>
          <form onSubmit={handleLiftFreezeSubmit} className="space-y-4">
            <label className="block">
              <span className="field-label">What was done</span>
              <textarea
                required
                minLength={10}
                rows={3}
                value={liftFreezeReason}
                onChange={(e) => setLiftFreezeReason(e.target.value)}
                placeholder="How the incident was contained, and who confirmed it"
                className="field h-auto w-full py-2"
              />
            </label>
            {liftFreezeError && (
              <p role="alert" className="text-sm text-rose-700">
                {liftFreezeError}
              </p>
            )}
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setShowLiftFreezeModal(false)} className="btn">
                Cancel
              </button>
              <button type="submit" disabled={liftFreezeBusy} className="btn btn-primary">
                {liftFreezeBusy ? 'Lifting...' : 'Lift freeze'}
              </button>
            </div>
          </form>
        </Dialog>
      )}
      {showMFAModal && (
        <AccountSecurityModal
          user={user}
          onUserUpdated={(updated) => setUser(updated)}
          onClose={() => setShowMFAModal(false)}
        />
      )}

      {showShortcutsModal && (
        <Dialog title="Keyboard shortcuts" onClose={() => setShowShortcutsModal(false)}>
          <dl className="divide-y divide-slate-100 text-sm">
            {[
              ['Search or go to', 'Ctrl K or Cmd K'],
              ['Go to a page, in the order of the menu', '1 to 8'],
              ['Refresh', 'R'],
              ['Show or hide this list', '?'],
            ].map(([what, keys]) => (
              <div key={what} className="flex items-center justify-between gap-4 py-2.5">
                <dt className="text-slate-700">{what}</dt>
                <dd className="text-slate-900">{keys}</dd>
              </div>
            ))}
          </dl>
          <p className="mt-3 text-xs text-slate-600">They do not work while you type in a field or in a session.</p>
        </Dialog>
      )}

      {showPaletteModal && (
        <CommandPaletteModal
          items={buildPaletteItems({
            user,
            visibleTabs: navItems.map((item) => item.id),
            targets,
            requests,
          })}
          onClose={() => setShowPaletteModal(false)}
          onExecute={async (action: PaletteAction) => {
            setShowPaletteModal(false);
            if ((action.type === 'open_ssh' || action.type === 'open_rdp') && !(await confirmLeavingSession())) return;
            if (action.type === 'tab') {
              void selectTab(action.tab);
            } else if (action.type === 'open_ssh') {
              setActiveRDP(null);
              setPlaybackTarget(null);
              setWatchSessionId(null);
              setActiveTerminal({
                grantId: action.request.id,
                targetName: action.request.target_name,
                expiresAt: action.request.expires_at,
              });
            } else if (action.type === 'open_rdp') {
              setActiveTerminal(null);
              setPlaybackTarget(null);
              setWatchSessionId(null);
              setActiveRDP({
                grantId: action.request.id,
                targetName: action.request.target_name,
                eamTier: action.request.target_eam_tier,
                expiresAt: action.request.expires_at,
              });
            } else if (action.type === 'refresh') {
              void loadWorkspace(user);
            } else if (action.type === 'open_security') {
              setShowMFAModal(true);
            } else if (action.type === 'open_shortcuts') {
              setShowShortcutsModal(true);
            }
          }}
        />
      )}
    </div>
  );
}

/** One thing that waits for this person, with the button that deals with it. */
function NextStep({ children, action, onAction, tone = 'warn' }: { children: React.ReactNode; action: string; onAction: () => void; tone?: 'good' | 'warn' | 'bad' }) {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-5 py-3.5">
      <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${{ good: 'bg-emerald-600', warn: 'bg-amber-500', bad: 'bg-rose-600' }[tone]}`} />
      <p className="min-w-0 flex-1 text-sm text-slate-700">{children}</p>
      <button
        type="button"
        onClick={onAction}
        className="btn btn-sm"
      >
        {action}
      </button>
    </div>
  );
}

export default App;
