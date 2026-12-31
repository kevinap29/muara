import { api, ApiError, configureApiHandlers } from '../api';
import {
  AUDIT_PAGE_SIZE,
  MAX_AUDIT_ITEMS,
  SSE_BACKOFF_MS,
  SSE_ENDPOINT,
  SSE_OAUTH_CLIENTS_REFRESH_DEBOUNCE_MS,
  SSE_REFRESH_DEBOUNCE_MS
} from '../constants';
import { extractErrorMessage } from '../helpers/format';
import type {
  AdminEventEnvelope,
  AuditFilter,
  AuditLogDto,
  AuthGateState,
  CapabilitiesDto,
  OAuthClientDto,
  OverviewDto,
  PatDto,
  ProfileDto,
  SecretRevealState,
  SseStatus,
  TabId,
  ToastItem,
  UpstreamDto
} from '../types';

export class ConsoleStore {
  authState = $state<AuthGateState>('checking');
  csrfNonce = $state('');
  sessionExpiresUtc = $state<string | null>(null);
  csrfBannerVisible = $state(false);
  loginBusy = $state(false);
  loginError = $state<string | null>(null);
  loginRetryAfterSec = $state(0);

  activeTab = $state<TabId>('overview');

  overview = $state.raw<OverviewDto | null>(null);
  capabilities = $state.raw<CapabilitiesDto | null>(null);
  upstreams = $state.raw<UpstreamDto[]>([]);
  profiles = $state.raw<ProfileDto[]>([]);
  pats = $state.raw<PatDto[]>([]);
  oauthClients = $state.raw<OAuthClientDto[]>([]);
  auditLogs = $state.raw<AuditLogDto[]>([]);

  auditFilter = $state<AuditFilter>({
    upstreamSlug: '',
    profileSlug: '',
    decision: ''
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
  private sseReconnectTimer: number | null = null;
  private upstreamRefreshTimer: number | null = null;
  private profileRefreshTimer: number | null = null;
  private oauthClientsRefreshTimer: number | null = null;
  private loginRetryTimer: number | null = null;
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
  };

  loadAllData = async (): Promise<void> => {
    this.loadingData = true;
    this.dataError = null;
    try {
      const capabilitiesPromise = api.getCapabilities().catch((err) => {
        if (err instanceof ApiError && err.status === 401) throw err;
        return null;
      });
      const [overview, upstreams, profiles, pats, oauthClients, capabilities] = await Promise.all([
        api.getOverview(),
        api.listUpstreams(),
        api.listProfiles(),
        api.listPats(),
        api.listOAuthClients(),
        capabilitiesPromise
      ]);
      if (this.authState !== 'authenticated') return;
      this.overview = overview;
      this.capabilities = capabilities;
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

  setAuditFilter = async (next: AuditFilter): Promise<void> => {
    this.auditFilter = { ...next };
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
    this.bootstrapAbort?.abort();
    this.auditAbort?.abort();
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
    this.clearRefreshTimers();
    this.csrfNonce = '';
    this.sessionExpiresUtc = null;
    this.csrfBannerVisible = false;
    this.secretReveal = null;
    this.overview = null;
    this.capabilities = null;
    this.upstreams = [];
    this.profiles = [];
    this.pats = [];
    this.oauthClients = [];
    this.auditLogs = [];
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

    const combined = [entry, ...this.auditLogs];
    this.replaceAuditLogs(combined);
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
      const delay = SSE_BACKOFF_MS[Math.min(this.sseAttempt, SSE_BACKOFF_MS.length - 1)];
      this.sseAttempt += 1;

      this.sseReconnectTimer = window.setTimeout(() => {
        this.sseReconnectTimer = null;
        this.connectSse();
      }, delay);
    };
  }

  private disconnectSse(): void {
    if (this.sseReconnectTimer !== null) {
      window.clearTimeout(this.sseReconnectTimer);
      this.sseReconnectTimer = null;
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
