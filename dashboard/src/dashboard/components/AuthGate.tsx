// Everything before the dashboard: the first-visit setup of a Hub without accounts, web-kit's
// shared sign-in card (password, authenticator code, Sign in with Google), and the security panel
// for an owner who still has to turn the authenticator app on.
import {
  defaultSecurityLabels,
  defaultSignInLabels,
  SecurityPanel,
  SignInCard,
  type SecurityLabels,
  type SignInLabels
} from "@rcooler/react-signin";
import { Button, Card, Field, Input, cx, useTheme } from "@rcooler/react-ui";
import { type FormEvent, type ReactNode, useState } from "react";
import { setUpHub, signInClient, signInErrorCode } from "../../api";
import type { ApiScope, HubSession } from "../../types";
import { dashboardLocale } from "../utils/formatting";
import { themeStorageKey } from "../config/navigation";
import { AegrailMarkFull } from "./AegrailMark";
import { InlineAlert, TextInput } from "./common";
import { Spinner, UiIcon } from "./UiIcon";

/** The shared texts in Aegrail's words: single sign-on is Google, accounts come from an admin. */
export const aegrailSignInLabels: SignInLabels = {
  ...defaultSignInLabels,
  login: "Email",
  sso: "Sign in with Google",
  ssoUnavailable: "Google sign-in is unavailable",
  ssoFailedTitle: "Could not sign in with Google",
  ssoFailedText:
    "If your Google account is not linked here yet, sign in with your password and link it under Settings, Sign-in security. The same email links nothing.",
  outageTitle: "Google is not answering",
  outageText: "Password sign-in works as always. The Google button comes back once Google answers.",
  notConfiguredText: "An admin sets the password on the Users page.",
  resetHint: "An admin turns it off on the Users page, or on the server with hub users reset-authenticator.",
  footNote: "Accounts are created by an admin."
};

export const aegrailSecurityLabels: SecurityLabels = {
  ...defaultSecurityLabels,
  notAvailable: "The authenticator needs AEGRAIL_HUB_USER_SECRET on the Hub and a password on the account.",
  ssoTitle: "Google account",
  ssoIntro: "Sign in with the “Sign in with Google” button.",
  linkIntro:
    "Press “Link” and sign in to Google: this account is linked to exactly the Google account you sign in with there. The same email links nothing.",
  link: "Link Google account",
  ssoAccount: "Google account",
  ssoDownNote: "When Google is unavailable, sign in with your password and code as before.",
  linkDone: "The Google account is linked.",
  linkFailed: "The Google account was not linked. Try again.",
  linkConflict: "This Google account is already linked to another account here.",
  ssoOutage: "Google is not answering. Try again later.",
  onlySignIn: "Google is this account's only way to sign in, so it stays linked."
};

export function AuthGate({
  auth,
  error,
  loading,
  notice,
  onAuthenticated,
  onSessionEnded,
  scope
}: {
  auth: HubSession | null;
  error: string;
  loading: boolean;
  notice?: "authenticator_on";
  onAuthenticated: () => Promise<void>;
  onSessionEnded: (reason: "authenticator_on" | "signed_out") => void;
  scope: ApiScope;
}) {
  const [theme, setTheme] = useTheme(themeStorageKey);
  const client = signInClient(scope);
  const page = (children: ReactNode) => <div className={cx("app si-page", theme === "light" && "light")}>{children}</div>;
  const themeSwitch = (
    <Button
      variant="ghost"
      square
      icon="sun"
      on={theme === "light"}
      aria-label="Light theme"
      aria-pressed={theme === "light"}
      onClick={() => setTheme(theme === "light" ? "dark" : "light")}
    />
  );
  // The master mark file for the theme with the name beside it: no glyph tile, no subtitle.
  const brand = (
    <div className="brand">
      <AegrailMarkFull dark={theme !== "light"} size={44} />
      <div className="bn grow">Aegrail</div>
    </div>
  );

  if (loading && !auth) {
    return page(<Spinner />);
  }
  if (auth?.setup_required) {
    return page(<SetupCard brand={brand} controls={themeSwitch} onDone={onAuthenticated} scope={scope} />);
  }
  if (auth?.authenticated && !auth.dashboard_ready) {
    return page(
      <Card className="si si-setup">
        {brand}
        <div className="stack">
          <h1 className="h1">Turn the authenticator on</h1>
          <p className="mu">
            The owner account signs in with a password and a code from an authenticator app. Turn it on to open the dashboard; afterwards you sign in once
            more with your password and the first code.
          </p>
        </div>
        <SecurityPanel
          client={client}
          appName="Aegrail"
          intro={auth.user?.email}
          labels={aegrailSecurityLabels}
          locale={dashboardLocale}
          onSessionEnded={onSessionEnded}
        />
      </Card>
    );
  }
  return page(
    <>
      {error && !auth && <InlineAlert message={error} />}
      <SignInCard
        client={client}
        account
        brand={brand}
        controls={themeSwitch}
        labels={aegrailSignInLabels}
        passiveCheck={false}
        {...(notice ? { notice } : {})}
        onSignedIn={() => void onAuthenticated()}
      />
    </>
  );
}

const setupProblems: Record<string, string> = {
  setup_disabled: "Ask the Hub operator to configure AEGRAIL_HUB_SETUP_TOKEN before setup.",
  invalid_setup_token: "Check the setup token supplied by the Hub operator.",
  setup_done: "The Hub is already set up. Sign in instead.",
  too_many_attempts: "Too many attempts. Try again in a few minutes.",
  bad_request: "The Hub refused the request. Reload the page and try again."
};

/** The first visit of a Hub without accounts: the first account becomes the owner. */
function SetupCard({ brand, controls, onDone, scope }: { brand: ReactNode; controls: ReactNode; onDone: () => Promise<void>; scope: ApiScope }) {
  const [setupToken, setSetupToken] = useState("");
  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setProblem("");
    try {
      await setUpHub(scope, { setup_token: setupToken.trim(), email, display_name: displayName, password });
      await onDone();
    } catch (caught) {
      const code = signInErrorCode(caught);
      if (code === "setup_done") {
        await onDone();
      }
      setProblem(code === "invalid_input"
        ? "Check the email and use a password of at least 12 characters."
        : setupProblems[code] ?? "The Hub could not create the account. Try again in a minute.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="si">
      {brand}
      <form className="form si-form" onSubmit={(event) => void submit(event)}>
        <div>
          <h1 className="h1">Set up Aegrail</h1>
          <p className="mu">Enter the setup token from your Hub operator to create the first owner account. You’ll set up an authenticator app next.</p>
        </div>
        {problem && <InlineAlert message={problem} />}
        <TextInput label="Setup token" type="password" autoComplete="off" required value={setupToken} onChange={setSetupToken} />
        <TextInput label="Email" type="email" autoComplete="username" required value={email} onChange={setEmail} />
        <TextInput label="Name" autoComplete="name" value={displayName} onChange={setDisplayName} />
        <Field label="Password" hint="At least 12 characters.">
          {(control) => (
            <Input
              {...control}
              autoComplete="new-password"
              minLength={12}
              required
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
          )}
        </Field>
        <Button variant="primary" type="submit" disabled={busy}>
          {busy ? <Spinner /> : <UiIcon name="key" />}
          Create owner and continue
        </Button>
      </form>
      <div className="si-foot">
        <span className="grow">Link your Google account under Settings once you are in.</span>
        {controls}
      </div>
    </Card>
  );
}
