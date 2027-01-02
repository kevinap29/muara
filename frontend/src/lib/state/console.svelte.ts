import { api, ApiError, configureApiHandlers } from '../api';
import {
  AUDIT_PAGE_SIZE,
  DEFAULT_CAPTURE_DURATION_MIN,
  MAX_AUDIT_ITEMS,
  RELATIVE_TIME_TICK_MS,
  SSE_BACKOFF_MS,
  SSE_ENDPOINT,
  SSE_OAUTH_CLIENTS_REFRESH_DEBOUNCE_MS,
  SSE_REFRESH_DEBOUNCE_MS,
  SSE_SETTINGS_REFRESH_DEBOUNCE_MS,
  TAB_IDS
} from '../constants';
import { extractErrorMessage } from '../helpers/format';
import type {
  AdminEventEnvelope,
  AuditActorFilter,
  AuditFilter,
  AuditLogDto,
  AuthGateState,
  CapabilitiesDto,
  LiveAuditCaptureStatusDto,
  OAuthClientDto,
  OverviewDto,
  PatDto,
  ProfileDto,
  SecretRevealState,
  SettingsResponseDto,
  SettingValue,
  SseStatus,
  TabId,
  ToastItem,
  UpstreamDto
} from '../types';

function readTabFromHash(): TabId | null {
  if (typeof window === 'undefined') return null;
  const raw = window.location.hash.replace(/^#/, '').trim().toLowerCase();
  return TAB_IDS.includes(raw) ? (raw as TabId) : null;
}

export class ConsoleStore {
  authState = $state<AuthGateState>('checking');
  csrfNonce = $state('');
  sessionExpiresUtc = $state<string | null>(null);
  csrfBannerVisible = $state(false);
  loginBusy = $state(false);
  loginError = $state<string | null>(null);
  loginRetryAfterSec = $state(0);

  activeTab = $state<TabId>(readTabFromHash() ?? 'overview');
  relativeTimeTick = $state(0);

  overview = $state.raw<OverviewDto | null>(null);
  capabilities = $state.raw<CapabilitiesDto | null>(null);
  settings = $state.raw<SettingsResponseDto | null>(null);
  settingsLoading = $state(false);
  settingsSaving = $state(false);
  settingsResettingKey = $state<string | null>(null);
  settingsError = $state<string | null>(null);
  settingsDirtyCount = $state(0);
  systemRestarting = $state(false);
  systemRestartPhase = $state<string | null>(null);
  upstreams = $state.raw<UpstreamDto[]>([]);
  profiles = $state.raw<ProfileDto[]>([]);
  pats = $state.raw<PatDto[]>([]);
  oauthClients = $state.raw<OAuthClientDto[]>([]);
  auditLogs = $state.raw<AuditLogDto[]>([]);
  auditCapture = $state.raw<LiveAuditCaptureStatusDto | null>(null);
  auditCaptureBusy = $state(false);
  auditCaptureClearSeq = $state(0);
  pausedAuditStream = $state(false);
  pendingAuditEntries = $state.raw<AuditLogDto[]>([]);
  pendingEditOAuthClientId = $state<string | null>(null);
  auditActorFilter = $state.raw<AuditActorFilter | null>(null);

  auditFilter = $state<AuditFilter>({
    upstreamSlug: '',
    profileSlug: '',
    decision: '',
    search: ''
  });
  auditHasMore = $state(false);

  loadingData = $state(false);
  refreshingAll = $state(false);
  loadingAudit = $state(false);
  loadingOlderAudit = $state(false);
  dataError = $state<string | null>(null);
  auditError = $state<string | null>(null);

  sseStatus = $state<SseStatus>('disconnected');
  toasts = $state.raw<ToastItem[]>([]);
  secretReveal = $state.raw<SecretRevealState | null>(null);

  private eventSource: EventSource | null = null;
  private sseAttempt = 0;
  private restartAbort: AbortController | null = null;
  private sseReconnectTimer: number | null = null;
  private upstreamRefreshTimer: number | null = null;
  private profileRefreshTimer: number | null = null;
  private oauthClientsRefreshTimer: number | null = null;
  private settingsRefreshTimer: number | null = null;
  private loginRetryTimer: number | null = null;
  private relativeTickTimer: number | null = null;
  private hashChangeHandler: (() => void) | null = null;
  private sessionProbeInFlight = false;
  private toastSeq = 0;
  private toastTimers = new Map<number, number>();
  private auditIdSet: Record<string, true> = Object.create(null) as Record<string, true>;
  private bootstrapAbort: AbortController | null = null;
  private auditAbort: AbortController | null = null;
  private disposed = false;

  constructor() {
    configureApiHandlers({
      getCsrfNonce: () => this.csrfNonce,
      onUnauthorized: () => {
        if (this.authState === 'authenticated') {
          this.handleSessionExpired();
        }
      },
      onCsrfInvalid: () => {
        this.csrfBannerVisible = true;
      }
    });
  }

  bootstrap = async (): Promise<void> => {
    this.disposed = false;
    this.ensureHashListener();
    this.ensureRelativeTimeTicker();
    const hashTab = readTabFromHash();
    if (hashTab) {
      this.activeTab = hashTab;
    }
    this.bootstrapAbort?.abort();
    const controller = new AbortController();
    this.bootstrapAbort = controller;
    this.authState = 'checking';

    try {
      const session = await api.getSession(controller.signal);
      if (this.disposed || controller.signal.aborted) return;
      this.applyAuthenticatedSession(session.csrfNonce, session.expiresUtc);
      await this.loadAllData();
      this.connectSse();
    } catch (err) {
      if (this.disposed || controller.signal.aborted) return;
      if (err instanceof ApiError && err.status === 401) {
        this.authState = 'unauthenticated';
        return;
      }
      this.authState = 'unauthenticated';
      this.loginError = extractErrorMessage(err);
    }
  };

  reloadSession = async (): Promise<void> => {
    try {
      const session = await api.getSession();
      this.csrfNonce = session.csrfNonce;
      this.sessionExpiresUtc = session.expiresUtc;
      this.csrfBannerVisible = false;
      this.pushToast('success', 'Session refreshed.');
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        this.handleSessionExpired();
        return;
      }
      this.pushToast('error', extractErrorMessage(err));
    }
  };

  login = async (passphrase: string): Promise<boolean> => {
    if (this.loginBusy || this.loginRetryAfterSec > 0) return false;
    this.loginBusy = true;
    this.loginError = null;

    try {
      const session = await api.login(passphrase);
      this.clearLoginRetryTimer();
      this.applyAuthenticatedSession(session.csrfNonce, session.expiresUtc);
      await this.loadAllData();
      this.connectSse();
      return true;
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) {
        const waitSec = err.retryAfterSeconds ?? 30;
        this.startLoginRetryCountdown(waitSec);
        this.loginError = `Too many failed attempts. Wait ${waitSec}s before trying again.`;
      } else if (err instanceof ApiError && err.status === 401) {
        this.loginError = 'Invalid passphrase. Please try again.';
      } else {
        this.loginError = extractErrorMessage(err);
      }
      return false;
    } finally {
      this.loginBusy = false;
    }
  };

  logout = async (): Promise<void> => {
    this.disconnectSse();
    try {
      if (this.authState === 'authenticated') {
        await api.logout();
      }
    } catch {
      // Clear local session regardless of network outcome.
    } finally {
      this.resetAuthenticatedState();
      this.authState = 'unauthenticated';
    }
  };

  setTab = (tab: TabId): void => {
    this.activeTab = tab;
    if (typeof window !== 'undefined') {
      const targetHash = `#${tab}`;
      if (window.location.hash !== targetHash) {
        window.history.replaceState(null, '', targetHash);
      }
    }
  };

  openOAuthClientEditor = (clientId: string): void => {
    this.pendingEditOAuthClientId = clientId;
    this.setTab('auth');
  };

  consumePendingEditOAuthClientId = (): string | null => {
    const next = this.pendingEditOAuthClientId;
    this.pendingEditOAuthClientId = null;
    return next;
  };

  loadAllData = async (): Promise<void> => {
    this.loadingData = true;
    this.dataError = null;
    try {
      const capabilitiesPromise = api.getCapabilities().catch((err) => {
        if (err instanceof ApiError && err.status === 401) throw err;
        return null;
      });
      const capturePromise = api.getAuditCaptureStatus().catch((err) => {
        if (err instanceof ApiError && err.status === 401) throw err;
        return null;
      });
      let settingsFetchError: string | null = null;
      const settingsPromise = api.getSettings().catch((err) => {
        if (err instanceof ApiError && err.status === 401) throw err;
        settingsFetchError = extractErrorMessage(err);
        return null;
      });
      const [
        overview,
        upstreams,
        profiles,
        pats,
        oauthClients,
        capabilities,
        auditCapture,
        settings
      ] = await Promise.all([
        api.getOverview(),
        api.listUpstreams(),
        api.listProfiles(),
        api.listPats(),
        api.listOAuthClients(),
        capabilitiesPromise,
        capturePromise,
        settingsPromise
      ]);
      if (this.authState !== 'authenticated') return;
      this.overview = overview;
      this.capabilities = capabilities;
      this.auditCapture = auditCapture;
      this.settings = settings;
      this.settingsError = settingsFetchError;
      this.upstreams = upstreams;
      this.profiles = profiles;
      this.pats = pats;
      this.oauthClients = oauthClients;
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return;
      this.dataError = extractErrorMessage(err);
    } finally {
      this.loadingData = false;
    }

    await this.loadAudit(true);
  };

  refreshOverview = async (): Promise<void> => {
    try {
      const overview = await api.getOverview();
      if (this.authState === 'authenticated') {
        this.overview = overview;
      }
    } catch {
      // Background refresh keeps current snapshot on transient failures.
    }
  };

  loadCapabilities = async (): Promise<void> => {
    if (this.authState !== 'authenticated') return;
    try {
      const capabilities = await api.getCapabilities();
      if (this.authState === 'authenticated') {
        this.capabilities = capabilities;
      }
    } catch {
      // Background refresh keeps current snapshot on transient failures.
    }
  };

  setSettingsDirtyCount = (count: number): void => {
    this.settingsDirtyCount = Math.max(0, count);
  };

  loadSettings = async (silent = false): Promise<void> => {
    if (this.authState !== 'authenticated') return;
    if (!silent) {
      this.settingsLoading = true;
      this.settingsError = null;
    }
    try {
      const next = await api.getSettings();
      if (this.authState !== 'authenticated') return;
      this.settings = next;
      this.settingsError = null;
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return;
      if (!silent) {
        this.settingsError = extractErrorMessage(err);
      }
    } finally {
      if (!silent) {
        this.settingsLoading = false;
      }
    }
  };

  saveSettings = async (
    updates: Record<string, SettingValue>,
    confirmSensitive = false
  ): Promise<boolean> => {
    if (this.settingsSaving || this.authState !== 'authenticated') return false;
    const keys = Object.keys(updates);
    if (keys.length === 0) return false;

    this.settingsSaving = true;
    this.settingsError = null;
    try {
      const next = await api.updateSettings({ updates, confirmSensitive });
      if (this.authState !== 'authenticated') return false;
      this.settings = next;

      if (keys.some((k) => k.startsWith('Auth.'))) {
        await Promise.all([this.loadCapabilities(), this.refreshOverview()]);
      }

      const updatedSet = new Set(keys);
      const triggeredPendingRestart = next.settings.some(
        (item) => updatedSet.has(item.key) && item.pendingRestart
      );

      this.pushToast(
        triggeredPendingRestart ? 'warning' : 'success',
        triggeredPendingRestart
          ? `Saved ${keys.length} ${keys.length === 1 ? 'setting' : 'settings'}. Restart Muara to apply session limits.`
          : `Applied ${keys.length} ${keys.length === 1 ? 'setting' : 'settings'} live.`
      );
      return true;
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return false;
      const msg = extractErrorMessage(err);
      this.settingsError = msg;
      this.pushToast('error', msg);
      return false;
    } finally {
      this.settingsSaving = false;
    }
  };

  resetSetting = async (key: string): Promise<boolean> => {
    if (
      this.settingsSaving ||
      this.settingsResettingKey !== null ||
      this.systemRestarting ||
      this.authState !== 'authenticated'
    ) {
      return false;
    }

    this.settingsResettingKey = key;
    this.settingsError = null;
    try {
      const next = await api.resetSetting(key);
      if (this.authState !== 'authenticated') return false;
      this.settings = next;

      if (key.startsWith('Auth.')) {
        await Promise.all([this.loadCapabilities(), this.refreshOverview()]);
      }

      const updatedItem = next.settings.find((item) => item.key === key);
      const formattedVal = updatedItem
        ? Array.isArray(updatedItem.value)
          ? `${updatedItem.value.length} pattern(s)`
          : String(updatedItem.value)
        : '';

      this.pushToast(
        'success',
        updatedItem
          ? `Reset ${key} to ${updatedItem.source} (${formattedVal}).`
          : `Reset ${key}.`
      );
      return true;
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return false;
      const msg = extractErrorMessage(err);
      this.settingsError = msg;
      this.pushToast('error', msg);
      return false;
    } finally {
      this.settingsResettingKey = null;
    }
  };

  restartGateway = async (): Promise<boolean> => {
    if (this.systemRestarting || this.settingsSaving || this.authState !== 'authenticated') {
      return false;
    }

    this.restartAbort?.abort();
    const abort = new AbortController();
    this.restartAbort = abort;

    this.systemRestarting = true;
    this.systemRestartPhase = 'Requesting in-process host restart...';
    this.settingsError = null;

    let restartAfterMs = 250;
    let previousBootId: string | null = this.overview?.bootId ?? null;
    try {
      const response = await api.restartSystem();
      if (typeof response?.restartAfterMs === 'number' && response.restartAfterMs >= 0) {
        restartAfterMs = response.restartAfterMs;
      }
      if (typeof response?.previousBootId === 'string' && response.previousBootId.length > 0) {
        previousBootId = response.previousBootId;
      }
    } catch (err) {
      if (this.restartAbort === abort) {
        this.restartAbort = null;
      }
      this.systemRestarting = false;
      this.systemRestartPhase = null;
      if (err instanceof ApiError && err.status === 401) return false;
      let msg = extractErrorMessage(err);
      if (
        err instanceof ApiError &&
        err.status === 429 &&
        err.retryAfterSeconds !== null &&
        !/\b\d+\s*s\b/i.test(msg)
      ) {
        msg = `${msg} Retry in ${err.retryAfterSeconds}s.`;
      }
      this.settingsError = msg;
      this.pushToast('error', msg);
      return false;
    }

    // Close the existing SSE stream immediately so the old Kestrel host can drain cleanly.
    this.disconnectSse();
    this.systemRestartPhase = 'Waiting for Muara to come back online...';

    const sleep = (ms: number): Promise<boolean> =>
      new Promise((resolve) => {
        if (abort.signal.aborted) {
          resolve(false);
          return;
        }
        const timer = window.setTimeout(() => {
          abort.signal.removeEventListener('abort', onAbort);
          resolve(true);
        }, ms);
        const onAbort = (): void => {
          window.clearTimeout(timer);
          resolve(false);
        };
        abort.signal.addEventListener('abort', onAbort, { once: true });
      });

    try {
      const initialWaitMs = Math.max(400, restartAfterMs + 350);
      if (!(await sleep(initialWaitMs))) {
        return false;
      }

      const maxAttempts = 60;
      let sawDisconnect = false;
      for (let attempt = 0; attempt < maxAttempts; attempt++) {
        if (abort.signal.aborted || this.disposed || this.authState !== 'authenticated') {
          return false;
        }

        try {
          const overview = await api.getOverview(abort.signal);
          if (abort.signal.aborted || this.disposed || this.authState !== 'authenticated') {
            return false;
          }

          const hasBootIds = Boolean(previousBootId) && Boolean(overview.bootId);
          const isOldHostStillDraining = hasBootIds
            ? overview.bootId === previousBootId
            : !sawDisconnect && attempt < 2;
          if (isOldHostStillDraining) {
            if (!(await sleep(500))) {
              return false;
            }
            continue;
          }

          this.overview = overview;
          this.systemRestartPhase = 'Reloading settings and gateway state...';
          await Promise.all([
            this.loadSettings(true),
            this.loadCapabilities(),
            this.refreshUpstreamsAndProfiles()
          ]);

          if (abort.signal.aborted || this.disposed || this.authState !== 'authenticated') {
            return false;
          }

          this.connectSse();
          this.pushToast(
            'success',
            this.settings?.hasPendingRestart
              ? 'Muara restarted, though restart-required settings still differ from boot values.'
              : 'Muara restarted and applied updated session limits.'
          );
          return true;
        } catch (err) {
          if (abort.signal.aborted || this.disposed) {
            return false;
          }
          if (err instanceof ApiError && err.status === 401) {
            return false;
          }
          sawDisconnect = true;
          // Transient connection reset / 502 / 503 while Kestrel re-binds -> retry.
        }

        if (!(await sleep(500))) {
          return false;
        }
      }

      if (!this.disposed && this.authState === 'authenticated') {
        this.connectSse();
        this.pushToast(
          'warning',
          'Muara is taking longer than expected to respond. Refresh the page in a moment.'
        );
      }
      return false;
    } finally {
      if (this.restartAbort === abort) {
        this.restartAbort = null;
      }
      this.systemRestarting = false;
      this.systemRestartPhase = null;
    }
  };

  refreshUpstreamsAndProfiles = async (): Promise<void> => {
    try {
      const [overview, upstreams, profiles] = await Promise.all([
        api.getOverview(),
        api.listUpstreams(),
        api.listProfiles()
      ]);
      if (this.authState !== 'authenticated') return;
      this.overview = overview;
      this.upstreams = upstreams;
      this.profiles = profiles;
    } catch {
      // Ignore background SSE refresh failure; explicit actions report errors.
    }
  };

  refreshProfilesAndOverview = async (): Promise<void> => {
    try {
      const [overview, profiles] = await Promise.all([api.getOverview(), api.listProfiles()]);
      if (this.authState !== 'authenticated') return;
      this.overview = overview;
      this.profiles = profiles;
    } catch {
      // Ignore background SSE refresh failure.
    }
  };

  refreshPats = async (): Promise<void> => {
    const [pats, overview] = await Promise.all([api.listPats(), api.getOverview()]);
    if (this.authState !== 'authenticated') return;
    this.pats = pats;
    this.overview = overview;
  };

  refreshOAuthClients = async (): Promise<void> => {
    const [oauthClients, overview] = await Promise.all([
      api.listOAuthClients(),
      api.getOverview()
    ]);
    if (this.authState !== 'authenticated') return;
    this.oauthClients = oauthClients;
    this.overview = overview;
  };

  refreshAllUpstreams = async (): Promise<void> => {
    if (this.refreshingAll) return;
    this.refreshingAll = true;
    try {
      await api.refreshAllUpstreams();
      await this.refreshUpstreamsAndProfiles();
      this.pushToast('success', 'All upstreams refreshed.');
    } catch (err) {
      this.pushToast('error', extractErrorMessage(err));
    } finally {
      this.refreshingAll = false;
    }
  };

  loadAuditCapture = async (): Promise<void> => {
    if (this.authState !== 'authenticated') return;
    try {
      const status = await api.getAuditCaptureStatus();
      if (this.authState === 'authenticated') {
        this.auditCapture = status;
      }
    } catch {
      // Preserve last status on transient error.
    }
  };

  setAuditCapture = async (
    enabled: boolean,
    durationMinutes = DEFAULT_CAPTURE_DURATION_MIN
  ): Promise<boolean> => {
    if (this.auditCaptureBusy || this.authState !== 'authenticated') return false;
    this.auditCaptureBusy = true;
    try {
      const status = await api.setAuditCapture(
        enabled ? { enabled: true, durationMinutes } : { enabled: false }
      );
      this.auditCapture = status;
      this.pushToast(
        enabled ? 'success' : 'info',
        enabled
          ? `Payload capture enabled (${durationMinutes}m RAM-only window).`
          : 'Payload capture disabled (existing RAM entries kept until cleared or expired).'
      );
      return true;
    } catch (err) {
      this.pushToast('error', extractErrorMessage(err));
      return false;
    } finally {
      this.auditCaptureBusy = false;
    }
  };

  clearAuditCapture = async (): Promise<void> => {
    if (this.auditCaptureBusy || this.authState !== 'authenticated') return;
    this.auditCaptureBusy = true;
    try {
      await api.clearAuditCapture();
      this.auditCaptureClearSeq += 1;
      await this.loadAuditCapture();
      this.pushToast('info', 'Cleared RAM payload buffer.');
    } catch (err) {
      this.pushToast('error', extractErrorMessage(err));
    } finally {
      this.auditCaptureBusy = false;
    }
  };

  togglePauseAuditStream = (): void => {
    if (!this.pausedAuditStream) {
      this.pausedAuditStream = true;
      this.pushToast('info', 'Audit stream paused. Incoming events are buffered.');
      return;
    }

    this.pausedAuditStream = false;
    const queued = this.pendingAuditEntries;
    this.pendingAuditEntries = [];
    if (queued.length > 0) {
      const combined = [...queued, ...this.auditLogs];
      this.replaceAuditLogs(combined);
      this.pushToast(
        'success',
        `Resumed stream (+${queued.length} buffered ${queued.length === 1 ? 'event' : 'events'}).`
      );
    } else {
      this.pushToast('info', 'Audit stream resumed.');
    }
  };

  setAuditActorFilter = (next: AuditActorFilter | null): void => {
    this.auditActorFilter = next;
  };

  setAuditFilter = async (next: AuditFilter): Promise<void> => {
    this.auditFilter = {
      upstreamSlug: next.upstreamSlug,
      profileSlug: next.profileSlug,
      decision: next.decision,
      search: next.search ?? ''
    };
    this.pendingAuditEntries = [];
    await this.loadAudit(true);
  };

  loadAudit = async (reset = true): Promise<void> => {
    if (this.authState !== 'authenticated') return;
    this.auditAbort?.abort();
    const controller = new AbortController();
    this.auditAbort = controller;

    if (reset) {
      this.loadingAudit = true;
      this.auditError = null;
    } else {
      this.loadingOlderAudit = true;
    }

    try {
      const oldest = !reset && this.auditLogs.length > 0 ? this.auditLogs[this.auditLogs.length - 1] : null;
      const batch = await api.listAuditLogs(
        {
          limit: AUDIT_PAGE_SIZE,
          beforeUtc: oldest?.timestampUtc ?? null,
          filter: this.auditFilter
        },
        controller.signal
      );

      if (controller.signal.aborted || this.authState !== 'authenticated') return;

      if (reset) {
        this.replaceAuditLogs(batch);
        this.auditHasMore = batch.length === AUDIT_PAGE_SIZE && batch.length < MAX_AUDIT_ITEMS;
      } else {
        const merged = this.auditLogs.slice();
        for (const item of batch) {
          if (merged.length >= MAX_AUDIT_ITEMS) break;
          if (!this.auditIdSet[item.id]) {
            this.auditIdSet[item.id] = true;
            merged.push(item);
          }
        }
        this.auditLogs = merged;
        this.auditHasMore = batch.length === AUDIT_PAGE_SIZE && merged.length < MAX_AUDIT_ITEMS;
      }
    } catch (err) {
      if (controller.signal.aborted) return;
      if (err instanceof ApiError && err.status === 401) return;
      this.auditError = extractErrorMessage(err);
    } finally {
      if (!controller.signal.aborted) {
        this.loadingAudit = false;
        this.loadingOlderAudit = false;
      }
    }
  };

  showSecret = (payload: SecretRevealState): void => {
    this.secretReveal = payload;
  };

  clearSecretReveal = (): void => {
    this.secretReveal = null;
  };

  pushToast = (tone: ToastItem['tone'], message: string): void => {
    const id = ++this.toastSeq;
    const next = [...this.toasts, { id, tone, message }];
    if (next.length > 5) {
      const evicted = next.slice(0, next.length - 5);
      for (const item of evicted) {
        const evictedTimer = this.toastTimers.get(item.id);
        if (evictedTimer !== undefined) {
          window.clearTimeout(evictedTimer);
          this.toastTimers.delete(item.id);
        }
      }
    }
    this.toasts = next.slice(-5);

    const timer = window.setTimeout(() => {
      this.dismissToast(id);
    }, tone === 'error' ? 6000 : 4000);
    this.toastTimers.set(id, timer);
  };

  dismissToast = (id: number): void => {
    const timer = this.toastTimers.get(id);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      this.toastTimers.delete(id);
    }
    this.toasts = this.toasts.filter((t) => t.id !== id);
  };

  dismissCsrfBanner = (): void => {
    this.csrfBannerVisible = false;
  };

  dispose = (): void => {
    this.disposed = true;
    this.removeHashListener();
    this.clearRelativeTimeTicker();
    this.bootstrapAbort?.abort();
    this.auditAbort?.abort();
    this.restartAbort?.abort();
    this.disconnectSse();
    this.clearRefreshTimers();
    this.clearLoginRetryTimer();
    for (const timer of this.toastTimers.values()) {
      window.clearTimeout(timer);
    }
    this.toastTimers.clear();
  };

  private applyAuthenticatedSession(csrfNonce: string, expiresUtc: string): void {
    this.csrfNonce = csrfNonce;
    this.sessionExpiresUtc = expiresUtc;
    this.csrfBannerVisible = false;
    this.loginError = null;
    this.authState = 'authenticated';
  }

  private handleSessionExpired(): void {
    this.disconnectSse();
    this.resetAuthenticatedState();
    this.authState = 'unauthenticated';
    this.loginError = 'Your session expired. Sign in again to continue.';
  }

  private resetAuthenticatedState(): void {
    this.auditAbort?.abort();
    this.restartAbort?.abort();
    this.restartAbort = null;
    this.clearRefreshTimers();
    this.csrfNonce = '';
    this.sessionExpiresUtc = null;
    this.csrfBannerVisible = false;
    this.secretReveal = null;
    this.overview = null;
    this.capabilities = null;
    this.settings = null;
    this.settingsLoading = false;
    this.settingsSaving = false;
    this.settingsResettingKey = null;
    this.settingsError = null;
    this.settingsDirtyCount = 0;
    this.systemRestarting = false;
    this.systemRestartPhase = null;
    this.upstreams = [];
    this.profiles = [];
    this.pats = [];
    this.oauthClients = [];
    this.auditLogs = [];
    this.pendingAuditEntries = [];
    this.pausedAuditStream = false;
    this.auditCapture = null;
    this.auditCaptureBusy = false;
    this.auditCaptureClearSeq += 1;
    this.pendingEditOAuthClientId = null;
    this.auditActorFilter = null;
    this.auditFilter = {
      upstreamSlug: '',
      profileSlug: '',
      decision: '',
      search: ''
    };
    this.auditHasMore = false;
    this.dataError = null;
    this.auditError = null;
    this.auditIdSet = Object.create(null) as Record<string, true>;
  }

  private replaceAuditLogs(items: AuditLogDto[]): void {
    const nextIds: Record<string, true> = Object.create(null) as Record<string, true>;
    const deduped: AuditLogDto[] = [];
    for (const item of items) {
      if (deduped.length >= MAX_AUDIT_ITEMS) break;
      if (!nextIds[item.id]) {
        nextIds[item.id] = true;
        deduped.push(item);
      }
    }
    this.auditIdSet = nextIds;
    this.auditLogs = deduped;
  }

  private prependAuditEntry(entry: AuditLogDto): void {
    if (!entry || typeof entry.id !== 'string' || !entry.id) return;
    if (this.auditIdSet[entry.id]) return;

    if (this.auditFilter.decision && entry.decision !== this.auditFilter.decision) return;
    if (
      this.auditFilter.upstreamSlug.trim() &&
      entry.upstreamSlug !== this.auditFilter.upstreamSlug.trim()
    ) {
      return;
    }
    if (
      this.auditFilter.profileSlug.trim() &&
      entry.profileSlug !== this.auditFilter.profileSlug.trim()
    ) {
      return;
    }
    const serverSearch = (this.auditFilter.search ?? '').trim().toLowerCase();
    if (serverSearch) {
      const clientIdMatch = (entry.clientId ?? '').toLowerCase().includes(serverSearch);
      const actorNameMatch = (entry.actorName ?? '').toLowerCase().includes(serverSearch);
      if (!clientIdMatch && !actorNameMatch) return;
    }

    if (this.pausedAuditStream) {
      if (this.pendingAuditEntries.some((item) => item.id === entry.id)) return;
      this.pendingAuditEntries = [entry, ...this.pendingAuditEntries].slice(0, MAX_AUDIT_ITEMS);
      return;
    }

    const combined = [entry, ...this.auditLogs];
    this.replaceAuditLogs(combined);
    if (this.auditCapture?.enabled) {
      void this.loadAuditCapture();
    }
  }

  private connectSse(): void {
    if (this.disposed || this.authState !== 'authenticated') return;
    this.disconnectSse();

    this.sseStatus = this.sseAttempt === 0 ? 'connecting' : 'reconnecting';
    const es = new EventSource(SSE_ENDPOINT, { withCredentials: true });
    this.eventSource = es;

    es.onopen = () => {
      if (this.eventSource !== es) return;
      this.sseAttempt = 0;
      this.sseStatus = 'connected';
    };

    es.addEventListener('connected', () => {
      if (this.eventSource !== es) return;
      this.sseAttempt = 0;
      this.sseStatus = 'connected';
    });

    es.addEventListener('heartbeat', () => {
      if (this.eventSource !== es) return;
      this.sseStatus = 'connected';
    });

    es.addEventListener('catalog_changed', () => {
      this.scheduleUpstreamRefresh();
    });

    es.addEventListener('upstream_health', () => {
      this.scheduleUpstreamRefresh();
    });

    es.addEventListener('profile_updated', () => {
      this.scheduleProfileRefresh();
    });

    es.addEventListener('oauth_clients_changed', () => {
      this.scheduleOAuthClientsRefresh();
    });

    es.addEventListener('settings_changed', () => {
      this.scheduleSettingsRefresh();
    });

    es.addEventListener('audit_entry', (event: Event) => {
      if (this.eventSource !== es) return;
      try {
        const messageEvent = event as MessageEvent<string>;
        const envelope = JSON.parse(messageEvent.data) as AdminEventEnvelope<AuditLogDto>;
        if (envelope?.data) {
          this.prependAuditEntry(envelope.data);
        }
      } catch {
        // Ignore malformed SSE payload frames.
      }
    });

    es.onerror = () => {
      if (this.eventSource !== es) return;
      es.close();
      this.eventSource = null;

      if (this.disposed || this.authState !== 'authenticated') {
        this.sseStatus = 'disconnected';
        return;
      }

      this.sseStatus = 'reconnecting';
      void this.probeSessionAfterSseError();
      const delay = SSE_BACKOFF_MS[Math.min(this.sseAttempt, SSE_BACKOFF_MS.length - 1)];
      this.sseAttempt += 1;

      this.sseReconnectTimer = window.setTimeout(() => {
        this.sseReconnectTimer = null;
        this.connectSse();
      }, delay);
    };
  }

  private async probeSessionAfterSseError(): Promise<void> {
    if (this.sessionProbeInFlight || this.disposed || this.authState !== 'authenticated') return;
    this.sessionProbeInFlight = true;
    try {
      await api.getSession();
    } catch (err) {
      if (!this.disposed && err instanceof ApiError && err.status === 401) {
        this.handleSessionExpired();
      }
    } finally {
      this.sessionProbeInFlight = false;
    }
  }

  private ensureHashListener(): void {
    if (typeof window === 'undefined' || this.hashChangeHandler) return;
    this.hashChangeHandler = () => {
      const next = readTabFromHash();
      if (next && next !== this.activeTab) {
        this.activeTab = next;
      }
    };
    window.addEventListener('hashchange', this.hashChangeHandler);
  }

  private removeHashListener(): void {
    if (typeof window === 'undefined' || !this.hashChangeHandler) return;
    window.removeEventListener('hashchange', this.hashChangeHandler);
    this.hashChangeHandler = null;
  }

  private ensureRelativeTimeTicker(): void {
    if (typeof window === 'undefined' || this.relativeTickTimer !== null) return;
    this.relativeTickTimer = window.setInterval(() => {
      this.relativeTimeTick += 1;
    }, RELATIVE_TIME_TICK_MS);
  }

  private clearRelativeTimeTicker(): void {
    if (this.relativeTickTimer !== null) {
      window.clearInterval(this.relativeTickTimer);
      this.relativeTickTimer = null;
    }
  }

  private disconnectSse(): void {
    if (this.sseReconnectTimer !== null) {
      window.clearTimeout(this.sseReconnectTimer);
      this.sseReconnectTimer = null;
    }
    if (this.settingsRefreshTimer !== null) {
      window.clearTimeout(this.settingsRefreshTimer);
      this.settingsRefreshTimer = null;
    }
    if (this.eventSource) {
      this.eventSource.close();
      this.eventSource = null;
    }
    this.sseAttempt = 0;
    this.sseStatus = 'disconnected';
  }

  private scheduleUpstreamRefresh(): void {
    if (this.upstreamRefreshTimer !== null) return;
    this.upstreamRefreshTimer = window.setTimeout(() => {
      this.upstreamRefreshTimer = null;
      void this.refreshUpstreamsAndProfiles();
    }, SSE_REFRESH_DEBOUNCE_MS);
  }

  private scheduleProfileRefresh(): void {
    if (this.profileRefreshTimer !== null) return;
    this.profileRefreshTimer = window.setTimeout(() => {
      this.profileRefreshTimer = null;
      void this.refreshProfilesAndOverview();
    }, SSE_REFRESH_DEBOUNCE_MS);
  }

  private scheduleOAuthClientsRefresh(): void {
    if (this.oauthClientsRefreshTimer !== null) {
      window.clearTimeout(this.oauthClientsRefreshTimer);
    }
    this.oauthClientsRefreshTimer = window.setTimeout(() => {
      this.oauthClientsRefreshTimer = null;
      if (this.disposed || this.authState !== 'authenticated') return;
      void this.refreshOAuthClients().catch(() => {
        // Ignore background SSE refresh failure; explicit actions report errors.
      });
    }, SSE_OAUTH_CLIENTS_REFRESH_DEBOUNCE_MS);
  }

  private scheduleSettingsRefresh(): void {
    if (this.settingsRefreshTimer !== null) {
      window.clearTimeout(this.settingsRefreshTimer);
    }
    this.settingsRefreshTimer = window.setTimeout(() => {
      this.settingsRefreshTimer = null;
      if (this.disposed || this.authState !== 'authenticated') return;
      void Promise.all([this.loadSettings(true), this.loadCapabilities(), this.refreshOverview()]);
    }, SSE_SETTINGS_REFRESH_DEBOUNCE_MS);
  }

  private clearRefreshTimers(): void {
    if (this.upstreamRefreshTimer !== null) {
      window.clearTimeout(this.upstreamRefreshTimer);
      this.upstreamRefreshTimer = null;
    }
    if (this.profileRefreshTimer !== null) {
      window.clearTimeout(this.profileRefreshTimer);
      this.profileRefreshTimer = null;
    }
    if (this.oauthClientsRefreshTimer !== null) {
      window.clearTimeout(this.oauthClientsRefreshTimer);
      this.oauthClientsRefreshTimer = null;
    }
    if (this.settingsRefreshTimer !== null) {
      window.clearTimeout(this.settingsRefreshTimer);
      this.settingsRefreshTimer = null;
    }
  }

  private startLoginRetryCountdown(seconds: number): void {
    this.clearLoginRetryTimer();
    this.loginRetryAfterSec = Math.max(1, seconds);
    this.loginRetryTimer = window.setInterval(() => {
      if (this.loginRetryAfterSec <= 1) {
        this.clearLoginRetryTimer();
        this.loginRetryAfterSec = 0;
      } else {
        this.loginRetryAfterSec -= 1;
      }
    }, 1000);
  }

  private clearLoginRetryTimer(): void {
    if (this.loginRetryTimer !== null) {
      window.clearInterval(this.loginRetryTimer);
      this.loginRetryTimer = null;
    }
    this.loginRetryAfterSec = 0;
  }
}

export const consoleStore = new ConsoleStore();
