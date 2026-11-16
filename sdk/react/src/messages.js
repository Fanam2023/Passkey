export const FRIENDLY_ERRORS = {
  CANCELLED: "The request was cancelled or timed out. Please try again.",
  ALREADY_REGISTERED: "This device already has a passkey for your account.",
  NOT_SUPPORTED: "Passkeys aren't supported on this browser. Please use your password.",
  NETWORK_ERROR: "We couldn't reach the server. Check your connection and try again.",
  UNAUTHORIZED: "Your session has expired. Please sign in again.",
  CONFIG_ERROR: "Passkeys aren't set up for this app yet.",
  VERIFICATION_FAILED: "We couldn't verify your passkey. Please try again or use your password.",
};

export function friendlyError(error) {
  if (!error) return "";
  return FRIENDLY_ERRORS[error.code] || error.message || "Something went wrong. Please try again.";
}
