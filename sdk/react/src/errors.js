/**
 * Normalised error thrown by every PasskeyHub SDK call.
 * `code` is stable and safe to switch on in app code.
 */
export class PasskeyError extends Error {
  constructor(code, message, cause) {
    super(message);
    this.name = "PasskeyError";
    this.code = code;
    this.cause = cause;
  }
}

export const PasskeyErrorCode = Object.freeze({
  NOT_SUPPORTED: "NOT_SUPPORTED",
  CANCELLED: "CANCELLED",
  ALREADY_REGISTERED: "ALREADY_REGISTERED",
  VERIFICATION_FAILED: "VERIFICATION_FAILED",
  UNAUTHORIZED: "UNAUTHORIZED",
  SERVER_ERROR: "SERVER_ERROR",
  NETWORK_ERROR: "NETWORK_ERROR",
  CONFIG_ERROR: "CONFIG_ERROR",
  UNKNOWN: "UNKNOWN",
});

export function toPasskeyError(err) {
  if (err instanceof PasskeyError) return err;
  const name = err && err.name;
  switch (name) {
    case "NotAllowedError":
    case "AbortError":
      return new PasskeyError("CANCELLED", "The passkey request was cancelled or timed out.", err);
    case "InvalidStateError":
      return new PasskeyError("ALREADY_REGISTERED", "A passkey for this account already exists on this device.", err);
    case "NotSupportedError":
    case "SecurityError":
      return new PasskeyError("NOT_SUPPORTED", "Passkeys are not supported in this browser or on this site.", err);
    case "TypeError":
      return new PasskeyError("NETWORK_ERROR", "Could not reach the passkey server.", err);
    default:
      break;
  }
  // @simplewebauthn wraps browser errors in WebAuthnError with a `code`
  if (err && err.code === "ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED") {
    return new PasskeyError("ALREADY_REGISTERED", "A passkey for this account already exists on this device.", err);
  }
  return new PasskeyError("UNKNOWN", (err && err.message) || "Unexpected passkey error.", err);
}
