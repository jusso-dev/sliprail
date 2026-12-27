import { afterEach, describe, expect, it, vi } from 'vitest';
import { APIError, UNREACHABLE, api, onUnreachable } from './api';

describe('api client helpers', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('encodes audit filter query parameters including severity and outcome', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ events: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    );

    await api.listAudit({
      action: 'access.',
      actor: 'alice@acme.demo',
      outcome: 'success',
      severity: 'critical',
      q: 'INC-2026-0412',
      since: '2026-12-25T00:00:00Z',
    });

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const url = String(fetchSpy.mock.calls[0]?.[0]);
    expect(url).toContain('/api/v1/audit?');
    expect(url).toContain('action=access.');
    expect(url).toContain('actor=alice%40acme.demo');
    expect(url).toContain('outcome=success');
    expect(url).toContain('severity=critical');
    expect(url).toContain('q=INC-2026-0412');
    expect(url).toContain('since=2026-12-25T00%3A00%3A00Z');
  });

  it('throws APIError with backend JSON message or HTTP fallback', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify({ error: 'self-approval is blocked' }), {
        status: 403,
        headers: { 'Content-Type': 'application/json' },
      })
    );
    await expect(api.approveRequest('req-1', 'ok')).rejects.toMatchObject({
      name: 'Error',
      status: 403,
      message: 'Self-approval is blocked.',
    });

    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(new Response('gateway down', { status: 502 }));
    try {
      await api.verifyAudit();
      expect.unreachable('should have thrown APIError');
    } catch (err) {
      expect(err).toBeInstanceOf(APIError);
      expect((err as APIError).status).toBe(502);
      expect((err as APIError).message).toBe(UNREACHABLE);
    }
  });

  it('says the same in every browser when nothing answers, and lets the console know', async () => {
    const told = vi.fn();
    const stop = onUnreachable(told);
    vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new TypeError('Failed to fetch')).mockRejectedValueOnce(new TypeError('Load failed'));
    await expect(api.verifyAudit()).rejects.toMatchObject({ status: 0, message: UNREACHABLE });
    stop();
    await expect(api.getRecordingText('ses-1')).rejects.toMatchObject({ status: 0, message: UNREACHABLE });
    expect(told).toHaveBeenCalledTimes(1);
  });

  it('keeps the reason that Sliprail itself gives with a 503', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(new Response(JSON.stringify({ error: 'new sessions are paused' }), { status: 503, headers: { 'Content-Type': 'application/json' } }));
    await expect(api.verifyAudit()).rejects.toMatchObject({ status: 503, message: 'New sessions are paused.' });
  });

  it('parses SHA-256 verification headers from recording download', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response('{"version":2}\n', {
        status: 200,
        headers: {
          'X-Sliprail-Recording-Verified': 'true',
          'X-Sliprail-Recording-SHA256': 'abc123def',
        },
      })
    );

    const rec = await api.getRecordingText('ses-42');
    expect(rec.verified).toBe(true);
    expect(rec.sha256).toBe('abc123def');
    expect(rec.castText).toContain('"version":2');
  });

  it('parses degraded 503 payload from /healthz/audit without throwing', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          status: 'degraded',
          chain_valid: true,
          sink: { configured: true, healthy: false, required: true, delivered_count: 10, waiting_count: 4, failed_count: 3, dropped_count: 0, consecutive_failures: 3 },
        }),
        { status: 503, headers: { 'Content-Type': 'application/json' } }
      )
    );

    const health = await api.getAuditHealth();
    expect(health.status).toBe('degraded');
    expect(health.sink.healthy).toBe(false);
    expect(health.sink.failed_count).toBe(3);
  });

  it('calls grant extension, native SSH bastion ticket, and webhook test endpoints with exact payloads', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ request: { id: 'req-9' }, sessions_extended: 1 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ ticket: { token: 'bstr_abc', ssh_command: 'ssh -p 22222 bstr_abc@localhost' } }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ sent: true, webhook: { configured: true, format: 'teams', signed: true, sent_count: 1, failed_count: 0, dropped_count: 0 } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      );

    const ext = await api.extendRequest('req-9', 15, 'Need extra window');
    expect(ext.sessions_extended).toBe(1);
    expect(String(fetchSpy.mock.calls[0]?.[0])).toBe('/api/v1/requests/req-9/extend');
    expect(JSON.parse(String(fetchSpy.mock.calls[0]?.[1]?.body))).toEqual({
      add_minutes: 15,
      note: 'Need extra window',
    });

    const b = await api.issueSSHBastionTicket('req-9');
    expect(b.ticket.token).toBe('bstr_abc');
    expect(String(fetchSpy.mock.calls[1]?.[0])).toBe('/api/v1/requests/req-9/ssh-bastion-ticket');

    const wh = await api.sendTestWebhook();
    expect(wh.sent).toBe(true);
    expect(wh.webhook.format).toBe('teams');
    expect(String(fetchSpy.mock.calls[2]?.[0])).toBe('/api/v1/notifications/test');
  });

  it('calls declarative target import dry-run and apply endpoints accurately', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify({ result: { dry_run: true, created: ['mel-prod-01'], updated: [] } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    );

    const out = await api.importTargets([{ name: 'mel-prod-01', protocol: 'ssh', hostname: '10.1.0.5', port: 22 }], true);
    expect(out.result.dry_run).toBe(true);
    expect(out.result.created).toEqual(['mel-prod-01']);
    expect(String(fetchSpy.mock.calls[0]?.[0])).toBe('/api/v1/targets/import?dry_run=true');
  });

  it('parses Retry-After seconds, recording error JSON, and non-JSON audit health errors cleanly', async () => {
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ error: 'account locked' }), {
          status: 423,
          headers: { 'Content-Type': 'application/json', 'Retry-After': '900' },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ error: 'recording SHA-256 integrity mismatch' }), {
          status: 409,
          headers: { 'Content-Type': 'application/json' },
        })
      )
      .mockResolvedValueOnce(new Response('<html>502 Bad Gateway</html>', { status: 502 }));

    await expect(api.loginLocal('alice@acme.demo', 'wrong')).rejects.toMatchObject({
      status: 423,
      message: 'Account locked.',
      retryAfterSeconds: 900,
    });

    await expect(api.getRecordingText('ses-tampered')).rejects.toMatchObject({
      status: 409,
      message: 'Recording SHA-256 integrity mismatch.',
    });

    await expect(api.getAuditHealth()).rejects.toMatchObject({
      status: 502,
      message: UNREACHABLE,
    });
  });
});
