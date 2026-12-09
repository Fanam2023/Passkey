// Settings
export { PasskeyHubProvider, usePasskeyHubConfig } from "./context.jsx";

// Components
export { PasskeyLoginButton } from "./PasskeyLoginButton.jsx";
export { PasskeyPrompt } from "./PasskeyPrompt.jsx";
export { ManagePasskeys } from "./ManagePasskeys.jsx";
export { Passkey } from "./Passkey.jsx";

// Hook
export { usePasskey } from "./usePasskey.js";

// Common Fanam login page (one passkey for every Fanam app)
export { createFanamLogin, safeReturnTo } from "./fanamLogin.js";

// Framework-agnostic client + helpers
export { createPasskeyClient } from "./client.js";
export { PasskeyError, PasskeyErrorCode } from "./errors.js";
export { shouldShowPasskeyPrompt, resetPasskeyPrompt } from "./promptStorage.js";
export { friendlyError } from "./messages.js";
