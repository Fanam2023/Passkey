import React, { useEffect, useId, useRef, useState } from "react";
import { usePasskey } from "./usePasskey.js";
import { FingerprintIcon, CheckIcon, CloseIcon, Spinner } from "./icons.jsx";
import { friendlyError } from "./messages.js";
import { savePromptChoice, shouldShowPasskeyPrompt } from "./promptStorage.js";
import "./Passkey.css";

const DEFAULT_LABELS = {
  title: "Sign in faster next time",
  lead: "Create a passkey to sign in with your fingerprint, face or device PIN - no password needed.",
  benefits: [
    "Faster sign-in - one tap, no typing",
    "More secure - protected against phishing",
    "Nothing to remember - your device keeps it safe",
  ],
  create: "Create a passkey",
  later: "Not now",
  never: "Don't ask me again",
  successTitle: "Passkey created",
  successLead: "Next time, choose \"Sign in with a passkey\" on the login page.",
  done: "Done",
};

/**
 * Post-login prompt that invites the user to create a passkey.
 *
 * Props: everything usePasskey accepts (overrides <PasskeyHubProvider>) plus
 *   userId           who is signed in (e.g. their email) - remembers "Not now" / "Don't ask" per user
 *   open             control visibility yourself. If omitted, the prompt shows automatically when
 *                    passkeys are supported, the user hasn't dismissed it and has no passkey yet.
 *   checkExisting    automatic mode only: skip users who already have a passkey (default true)
 *   onClose(reason)  "created" | "later" | "never" | "dismissed"
 *   remindAfterDays  when "Not now" is chosen, ask again after N days (default 7)
 *   inline           render as a card in the page instead of a modal overlay
 *   labels           override any text
 */
export function PasskeyPrompt({
  open,
  onClose,
  userId,
  checkExisting = true,
  remindAfterDays = 7,
  inline = false,
  labels: labelOverrides,
  ...hookOptions
}) {
  const labels = { ...DEFAULT_LABELS, ...labelOverrides };
  const { register, isLoading, isSupported, status, error, client } = usePasskey(hookOptions);

  const [autoOpen, setAutoOpen] = useState(false);
  const [dontAsk, setDontAsk] = useState(false);
  const [closed, setClosed] = useState(false);
  const titleId = useId();
  const primaryRef = useRef(null);

  const controlled = open !== undefined;
  useEffect(() => {
    if (controlled) return undefined;
    if (!isSupported || !shouldShowPasskeyPrompt(userId, { remindAfterDays })) {
      setAutoOpen(false);
      return undefined;
    }
    if (!checkExisting) {
      setAutoOpen(true);
      return undefined;
    }
    // Only invite users who don't have a passkey yet (e.g. not right after a passkey sign-in).
    let cancelled = false;
    client
      .listPasskeys()
      .then((list) => !cancelled && setAutoOpen(list.length === 0))
      .catch(() => !cancelled && setAutoOpen(false));
    return () => {
      cancelled = true;
    };
  }, [controlled, isSupported, userId, remindAfterDays, checkExisting, client]);
  useEffect(() => {
    if (controlled && open) setClosed(false);
  }, [controlled, open]);

  const visible = (controlled ? open : autoOpen) && !closed && isSupported;
  const created = status === "success";

  const close = (requested) => {
    const reason = dontAsk && (requested === "later" || requested === "dismissed") ? "never" : requested;
    savePromptChoice(userId, reason === "dismissed" ? "later" : reason);
    setClosed(true);
    if (onClose) onClose(reason);
  };

  useEffect(() => {
    if (!visible) return undefined;
    if (primaryRef.current) primaryRef.current.focus();
    if (inline) return undefined;
    const onKey = (e) => {
      if (e.key === "Escape" && !isLoading) close(created ? "created" : "dismissed");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [visible, created, isLoading, inline]);

  if (!visible) return null;

  const body = (
    <div
      className={`pk-modal${inline ? " pk-modal-inline" : ""}`}
      role={inline ? "region" : "dialog"}
      aria-modal={inline ? undefined : true}
      aria-labelledby={titleId}
    >
      {!isLoading && (
        <button
          type="button"
          className="pk-close"
          aria-label="Close"
          onClick={() => close(created ? "created" : "dismissed")}
        >
          <CloseIcon />
        </button>
      )}

      {created ? (
        <>
          <div className="pk-icon-circle" style={{ color: "var(--pk-success)", background: "var(--pk-success-bg)" }}>
            <CheckIcon size={28} />
          </div>
          <h2 id={titleId}>{labels.successTitle}</h2>
          <p className="pk-lead">{labels.successLead}</p>
          <div className="pk-modal-actions">
            <button ref={primaryRef} type="button" className="pk-btn pk-btn-primary pk-btn-block" onClick={() => close("created")}>
              {labels.done}
            </button>
          </div>
        </>
      ) : (
        <>
          <div className="pk-icon-circle">
            <FingerprintIcon />
          </div>
          <h2 id={titleId}>{labels.title}</h2>
          <p className="pk-lead">{labels.lead}</p>
          <ul className="pk-benefits">
            {labels.benefits.map((b) => (
              <li key={b}>
                <CheckIcon />
                <span>{b}</span>
              </li>
            ))}
          </ul>
          <div className="pk-modal-actions">
            <button
              ref={primaryRef}
              type="button"
              className="pk-btn pk-btn-primary pk-btn-block"
              onClick={() => register().catch(() => {})}
              disabled={isLoading}
              aria-busy={isLoading}
            >
              {isLoading && <Spinner />}
              {isLoading ? "Waiting for your device..." : labels.create}
            </button>
            <button type="button" className="pk-btn pk-btn-ghost pk-btn-block" onClick={() => close("later")} disabled={isLoading}>
              {labels.later}
            </button>
          </div>
          <label className="pk-check">
            <input type="checkbox" checked={dontAsk} onChange={(e) => setDontAsk(e.target.checked)} />
            {labels.never}
          </label>
          {status === "error" && error && (
            <div className="pk-alert pk-alert-error" role="alert">
              {friendlyError(error)}
            </div>
          )}
        </>
      )}
    </div>
  );

  if (inline) return body;
  return (
    <div
      className="pk-overlay"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !isLoading) close(created ? "created" : "dismissed");
      }}
    >
      {body}
    </div>
  );
}

export default PasskeyPrompt;
