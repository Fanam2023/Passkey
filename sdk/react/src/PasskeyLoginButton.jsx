import React from "react";
import { usePasskey } from "./usePasskey.js";
import { KeyIcon, Spinner } from "./icons.jsx";
import { friendlyError } from "./messages.js";
import "./Passkey.css";

/**
 * "Sign in with a passkey" button for the login page.
 *
 * Props: everything usePasskey accepts (overrides <PasskeyHubProvider>; onLoggedIn gets your
 * backend's login response, onError ...) plus
 *   label             button text
 *   variant           "outline" (default) | "primary"
 *   block             full width (default true)
 *   hideIfUnsupported render nothing when the browser has no passkey support (default true)
 *   showError         show an inline error under the button (default true)
 *   className
 */
export function PasskeyLoginButton({
  label = "Sign in with a passkey",
  variant = "outline",
  block = true,
  hideIfUnsupported = true,
  showError = true,
  className = "",
  ...hookOptions
}) {
  const { login, isLoading, isSupported, status, error } = usePasskey(hookOptions);

  if (hideIfUnsupported && !isSupported) return null;

  return (
    <div className={className}>
      <button
        type="button"
        className={`pk-btn pk-btn-${variant}${block ? " pk-btn-block" : ""}`}
        onClick={() => login().catch(() => {})}
        disabled={!isSupported || isLoading}
        aria-busy={isLoading}
      >
        {isLoading ? <Spinner /> : <KeyIcon />}
        <span>{isLoading ? "Waiting for your device..." : label}</span>
      </button>
      {showError && status === "error" && error && (
        <div className="pk-alert pk-alert-error" role="alert">
          {(error.code === "SERVER_ERROR" && error.status === 404) || error.serverCode === "authentication_failed"
            ? "This passkey wasn't recognised. Sign in with your password, then create a passkey."
            : friendlyError(error)}
        </div>
      )}
    </div>
  );
}

export default PasskeyLoginButton;
