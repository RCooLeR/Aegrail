import { Button, Card, Field, Input, cx, useTheme } from "@rcooler/react-ui";
import { type FormEvent, type ReactNode, useState } from "react";
import { createHubUser, loginHubUser, MFARequiredError, startCurrentHubUserTOTP, verifyCurrentHubUserTOTP } from "../../api";
import type { ApiScope, HubAuthMe, HubUserTOTPEnrollment } from "../../types";
import { themeStorageKey } from "../config/navigation";
import { AegrailMarkFull } from "./AegrailMark";
import { InlineAlert, TextInput } from "./common";
import { Spinner, UiIcon } from "./UiIcon";

export function AuthGate({
  auth,
  error,
  loading,
  onAuthenticated,
  scope
}: {
  auth: HubAuthMe | null;
  error: string;
  loading: boolean;
  onAuthenticated: () => Promise<void>;
  scope: ApiScope;
}) {
  const requiresBootstrap = Boolean(auth?.requires_bootstrap);
  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [mfaRequired, setMFARequired] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState("");
  const [enrollment, setEnrollment] = useState<HubUserTOTPEnrollment | null>(null);
  const [setupCode, setSetupCode] = useState("");

  const [theme] = useTheme(themeStorageKey);
  const needsTOTPSetup = Boolean(auth?.authenticated && auth.totp_setup_required && auth.user);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    setFormError("");
    try {
      if (requiresBootstrap) {
        await createHubUser(scope, {
          access_level: "owner",
          display_name: displayName,
          email,
          password,
          status: "active",
          two_factor_required: true
        });
      }
      await loginHubUser(scope, { email, password, totp_code: totpCode });
      setMFARequired(false);
      await onAuthenticated();
    } catch (caught) {
      if (caught instanceof MFARequiredError) {
        setMFARequired(true);
        setFormError("Enter your 2FA code to finish signing in.");
      } else {
        setFormError(caught instanceof Error ? caught.message : String(caught));
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function startTOTPSetup() {
    setSubmitting(true);
    setFormError("");
    try {
      const result = await startCurrentHubUserTOTP(scope);
      setEnrollment(result.enrollment);
    } catch (caught) {
      setFormError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setSubmitting(false);
    }
  }

  async function verifyTOTPSetup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    setFormError("");
    try {
      await verifyCurrentHubUserTOTP(scope, setupCode);
      setEnrollment(null);
      setSetupCode("");
      await onAuthenticated();
    } catch (caught) {
      setFormError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setSubmitting(false);
    }
  }

  const busy = loading || submitting;
  const brand = (
    <div className="auth-brand">
      <AegrailMarkFull dark={theme !== "light"} size={56} />
      <span className="word">Aegrail</span>
    </div>
  );
  const frame = (children: ReactNode) => (
    <div className={cx("app auth", theme === "light" && "light")}>
      <main className="auth-card">
        {brand}
        <Card>
          <div className="form">{children}</div>
        </Card>
      </main>
    </div>
  );
  const codeField = (value: string, onChange: (value: string) => void, required: boolean) => (
    <Field label="2FA code">
      {(control) => (
        <Input
          {...control}
          autoComplete="one-time-code"
          inputMode="numeric"
          maxLength={8}
          placeholder="123456"
          required={required}
          value={value}
          onChange={(event) => onChange(event.target.value)}
        />
      )}
    </Field>
  );

  if (needsTOTPSetup) {
    return frame(
      <>
        <div>
          <div className="mu sm b">2FA required</div>
          <h1 className="h1">Secure this dashboard</h1>
        </div>
        <p className="mu" style={{ margin: 0 }}>Aegrail requires an authenticator app before dashboard access is unlocked.</p>
        {!enrollment ? (
          <Button variant="primary" disabled={busy} onClick={startTOTPSetup}>
            {busy ? <Spinner /> : <UiIcon name="key" />}
            Generate QR code
          </Button>
        ) : (
          <form className="form" onSubmit={verifyTOTPSetup}>
            <div className="totp">
              <img src={enrollment.qr_code_data_url} alt="2FA QR code" />
              <details>
                <summary>Cannot scan? Show secret</summary>
                <code className="code-inline">{enrollment.secret}</code>
              </details>
            </div>
            {codeField(setupCode, setSetupCode, true)}
            {(error || formError) && <InlineAlert message={formError || error} />}
            <Button variant="primary" type="submit" disabled={busy}>
              {busy ? <Spinner /> : <UiIcon name="shield" />}
              Verify and continue
            </Button>
          </form>
        )}
        {!enrollment && (error || formError) && <InlineAlert message={formError || error} />}
      </>
    );
  }

  return frame(
    <>
      <div>
        <div className="mu sm b">{requiresBootstrap ? "First user setup" : "Protected dashboard"}</div>
        <h1 className="h1">{requiresBootstrap ? "Create owner access" : "Sign in"}</h1>
      </div>
      <form className="form" onSubmit={submit}>
        {requiresBootstrap && <TextInput label="Name" autoComplete="name" value={displayName} onChange={setDisplayName} />}
        <TextInput label="Email" type="email" autoComplete="username" required value={email} onChange={(value) => {
          setEmail(value);
          setMFARequired(false);
        }} />
        <Field label="Password" {...(requiresBootstrap ? { hint: "At least 12 characters." } : {})}>
          {(control) => (
            <Input
              {...control}
              autoComplete={requiresBootstrap ? "new-password" : "current-password"}
              minLength={12}
              required
              type="password"
              value={password}
              onChange={(event) => {
                setPassword(event.target.value);
                setMFARequired(false);
              }}
            />
          )}
        </Field>
        {mfaRequired && codeField(totpCode, setTotpCode, false)}
        {(error || formError) && <InlineAlert message={formError || error} />}
        <Button variant="primary" type="submit" disabled={busy}>
          {busy ? <Spinner /> : <UiIcon name="key" />}
          {requiresBootstrap ? "Create and sign in" : "Sign in"}
        </Button>
      </form>
    </>
  );
}
