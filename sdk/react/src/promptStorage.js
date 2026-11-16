// Remembers when a user dismissed the "Create a passkey" prompt.
// Stored per user in localStorage; every access is guarded (private mode, SSR).
const KEY = (userId) => `passkeyhub-prompt:${userId || "anonymous"}`;
const DAY = 24 * 60 * 60 * 1000;

function read(userId) {
  try {
    const raw = window.localStorage.getItem(KEY(userId));
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function savePromptChoice(userId, choice) {
  try {
    window.localStorage.setItem(KEY(userId), JSON.stringify({ choice, at: Date.now() }));
  } catch {
    /* ignore */
  }
}

/**
 * Should the post-login prompt be shown for this user?
 * "never" -> never again; "later" -> again after remindAfterDays; "created" -> not again.
 */
export function shouldShowPasskeyPrompt(userId, { remindAfterDays = 7 } = {}) {
  const saved = read(userId);
  if (!saved) return true;
  if (saved.choice === "never" || saved.choice === "created") return false;
  if (saved.choice === "later") return Date.now() - saved.at > remindAfterDays * DAY;
  return true;
}

/** Clear the saved choice (e.g. after the user deletes all passkeys). */
export function resetPasskeyPrompt(userId) {
  try {
    window.localStorage.removeItem(KEY(userId));
  } catch {
    /* ignore */
  }
}
