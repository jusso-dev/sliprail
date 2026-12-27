import { useEffect, useState } from 'react';
import { ArrowRight } from 'lucide-react';
import { APIError, api } from '../lib/api';
import { formatAuthError, identityProviderSignIn, initialLocalCredentials, normaliseTOTPCode } from '../lib/auth';
import type { AuthConfig, User } from '../types';
import { roleNames } from './Badges';
import { Logo } from './Logo';

interface LoginViewProps {
  config: AuthConfig;
  /** Explains why the user was signed out, when it was not their own choice. */
  notice?: string;
  onLoggedIn: (user: User) => void;
}

export function LoginView({ config, notice, onLoggedIn }: LoginViewProps) {
  const initialCreds = initialLocalCredentials(config.demo_mode);
  const [email, setEmail] = useState(initialCreds.email);
  const [password, setPassword] = useState(initialCreds.password);
  const [totpCode, setTotpCode] = useState('');
  const [mfaPrompt, setMfaPrompt] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!config.demo_mode) {
      setEmail((prev) => (prev === 'alice.operator@acme.demo' ? '' : prev));
      setPassword((prev) => (prev === 'sliprail-demo' ? '' : prev));
    }
  }, [config.demo_mode]);

  const handleLocalSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const cleanedCode = mfaPrompt ? normaliseTOTPCode(totpCode) : undefined;
      const res = await api.loginLocal(email, password, cleanedCode);
      onLoggedIn(res.user);
    } catch (err) {
      if (err instanceof APIError && err.mfaRequired) {
        setMfaPrompt(true);
      }
      setError(formatAuthError(err, 'Sign-in failed'));
    } finally {
      setLoading(false);
    }
  };

  const handleDemoPersona = async (personaEmail: string) => {
    setError('');
    setLoading(true);
    try {
      const res = await api.loginDemo(personaEmail);
      onLoggedIn(res.user);
    } catch (err) {
      setError(formatAuthError(err, 'Demo sign-in failed'));
    } finally {
      setLoading(false);
    }
  };

  const field = 'field h-10 w-full';
  const label = 'field-label';

  return (
    <div className="grid min-h-screen bg-white lg:grid-cols-[minmax(0,34rem)_minmax(0,1fr)]">
      <main className="flex flex-col px-6 py-8 sm:px-12 lg:px-16">
        <Logo />
        <div className="my-auto w-full max-w-md py-10">
          <h1 className="text-2xl font-bold text-slate-900">Sign in</h1>
          <p className="mt-1 text-sm text-slate-600">{config.org_name}</p>

          {notice && !error && (
            <div role="status" className="mt-6 rounded-lg border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900">
              {notice}
            </div>
          )}
          {error && (
            <div role="alert" aria-live="assertive" className="mt-6 rounded-lg border border-rose-200 bg-rose-50 p-3 text-sm text-rose-800">
              {error}
            </div>
          )}

          {config.oidc_enabled && (
            <a
              href={identityProviderSignIn(window.location.search)}
              className="btn btn-primary mt-7 h-10 w-full"
            >
              {config.oidc_provider ? `Sign in with ${config.oidc_provider}` : 'Sign in with your work account'}
            </a>
          )}
          {config.oidc_enabled && config.local_enabled && (
            <div className="mt-6 flex items-center gap-3 text-xs text-slate-500">
              <span className="h-px flex-1 bg-slate-200" />
              or use a Sliprail account
              <span className="h-px flex-1 bg-slate-200" />
            </div>
          )}

          {config.local_enabled && (
            <form onSubmit={handleLocalSubmit} className="mt-7 space-y-5">
              <div>
                <label htmlFor="login-email" className={label}>
                  Email
                </label>
                <input
                  id="login-email"
                  type="email"
                  autoComplete="username"
                  required
                  value={email}
                  onChange={(e) => {
                    setEmail(e.target.value);
                    if (mfaPrompt) {
                      setMfaPrompt(false);
                      setTotpCode('');
                    }
                  }}
                  className={field}
                  placeholder="name@organisation.com.au"
                />
              </div>
              <div>
                <label htmlFor="login-password" className={label}>
                  Password
                </label>
                <input
                  id="login-password"
                  type="password"
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className={field}
                />
              </div>
              {mfaPrompt && (
                <div>
                  <label htmlFor="login-totp" className={label}>
                    Code from your authenticator app
                  </label>
                  <input
                    id="login-totp"
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    autoFocus
                    required
                    maxLength={8}
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    placeholder="123456"
                    className={`${field} font-mono tracking-[0.2em]`}
                  />
                </div>
              )}
              <button
                type="submit"
                disabled={loading}
                className={`btn h-10 w-full ${config.oidc_enabled ? '' : 'btn-primary'}`}
              >
                {loading ? 'Signing in...' : 'Sign in'}
              </button>
            </form>
          )}

          {config.demo_mode && config.demo_personas && config.demo_personas.length > 0 && (
            <section aria-labelledby="demo-people" className="mt-10">
              <h2 id="demo-people" className="text-sm font-medium text-slate-900">
                Try it as one of the demo people
              </h2>
              <ul className="mt-2 divide-y divide-slate-200 border-y border-slate-200">
                {config.demo_personas.map((p) => (
                  <li key={p.email}>
                    <button
                      type="button"
                      disabled={loading}
                      onClick={() => handleDemoPersona(p.email)}
                      className="group -mx-2 flex w-[calc(100%+1rem)] cursor-pointer items-center gap-3 rounded-lg px-2 py-2.5 text-left transition-colors hover:bg-slate-50"
                    >
                      <span className="min-w-0 flex-1">
                        <span className="text-sm font-medium text-slate-900">{p.display_name}</span>
                        <span className="text-sm text-slate-600">, {roleNames[p.role].toLowerCase()}</span>
                        <span className="block text-xs text-slate-500">{p.description}</span>
                      </span>
                      <ArrowRight className="h-4 w-4 shrink-0 text-slate-400 transition-colors group-hover:text-teal-800" />
                    </button>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>
        <p className="text-xs text-slate-500">
          Version {config.version}. Data location: {config.data_residency}.
        </p>
      </main>

      {/* The gate from the logo, drawn large, with one rail drawn aside. It ends above the text. */}
      <aside aria-label="About Sliprail" className="relative hidden overflow-hidden bg-slate-950 lg:flex lg:flex-col lg:justify-end">
        <svg viewBox="0 0 32 32" aria-hidden="true" className="absolute left-[calc(3.5rem-4.5vh)] top-[-6vh] h-[72vh] w-[72vh]">
          <path d="M2 4h24v5H7v4H2zM26 28H2v-5h19v-4h5z" className="fill-slate-900" />
          <path d="M10 13.5h22v5H10z" className="fill-teal-800" />
        </svg>
        <p className="relative max-w-lg p-14 text-lg text-slate-200 text-pretty">
          Sliprail gives people access to servers for a limited time, once somebody approves it. It signs in for them, and records what they do.
        </p>
      </aside>
    </div>
  );
}
