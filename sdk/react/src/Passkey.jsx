import React from "react";
import { usePasskey } from "./usePasskey.js";
import { FingerprintIcon } from "./icons.jsx";
import "./Passkey.css";

const DEFAULT_LABELS = {
  title: "Sign in with a Passkey",
  subtitle: "Use your fingerprint, face, or device PIN",
  register: "Create passkey",
  login: "Sign in with passkey",
  loading: "Please wait...",
  registered: "Passkey created successfully.",
  loggedIn: "Signed in successfully.",
  notSupported: "Passkeys are not supported on this browser.",
};

const FRIENDLY_ERRORS = {
  CANCELLED: "The request was cancelled. Please try again.",
  ALREADY_REGISTERED: "A passkey for this account already exists on this device.",
  NOT_SUPPORTED: "Passkeys are not supported on this browser.",
  NETWORK_ERROR: "Could not reach the server. Check your connection.",
};

/**
 * Ready-made passkey card.
 *
 * Props: everything usePasskey accepts (overrides <PasskeyHubProvider>:
 * serviceUrl, appKey, getAuthToken, exchangeUrl, onRegistered, onLoggedIn, onError) plus:
 *   mode         "both" | "register" | "login"   (default "both")
 *   labels       override any text in DEFAULT_LABELS
 *   showStatus   show support badges (default true)
 *   className    extra class on the card
 */
export function Passkey({
  mode = "both",
  labels: labelOverrides,
  showStatus = true,
  className = "",
  ...hookOptions
}) {
  const labels = { ...DEFAULT_LABELS, ...labelOverrides };
  const { register, login, status, action, error, isLoading, isSupported, isPlatformAvailable } =
    usePasskey(hookOptions);

  // errors are surfaced via state/onError; swallow the rejected promise here
  const safe = (fn) => () => fn().catch(() => {});

  let message = null;
  let tone = "info";
  if (status === "loading") message = labels.loading;
  if (status === "success") {
    message = action === "register" ? labels.registered : labels.loggedIn;
    tone = "success";
  }
  if (status === "error" && error) {
    message = FRIENDLY_ERRORS[error.code] || error.message;
    tone = "error";
  }

  return (
    <div className={`passkey-card ${className}`.trim()}>
      <div className="passkey-icon">
        <FingerprintIcon />
      </div>
      <h2 className="passkey-title">{labels.title}</h2>
      <p className="passkey-subtitle">{labels.subtitle}</p>

      <div className="passkey-actions">
        {mode !== "login" && (
          <button
            type="button"
            className="passkey-btn passkey-btn-primary"
            onClick={safe(register)}
            disabled={!isSupported || isLoading}
          >
            {labels.register}
          </button>
        )}
        {mode !== "register" && (
          <button
            type="button"
            className="passkey-btn passkey-btn-secondary"
            onClick={safe(login)}
            disabled={!isSupported || isLoading}
          >
            {labels.login}
          </button>
        )}
      </div>

      <div className="passkey-status">
        {showStatus && !isSupported && (
          <span className="passkey-badge passkey-badge-error">{labels.notSupported}</span>
        )}
        {showStatus && isPlatformAvailable && (
          <span className="passkey-badge passkey-badge-info">Device authenticator available</span>
        )}
        {message && (
          <p className={`passkey-status-line passkey-badge passkey-badge-${tone}`} role="status">
            {message}
          </p>
        )}
      </div>
    </div>
  );
}

export default Passkey;
