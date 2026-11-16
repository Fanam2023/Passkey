// Settings
export { PasskeyHubProvider, usePasskeyHubConfig } from "./context.jsx";

// Components
export { PasskeyLoginButton } from "./PasskeyLoginButton.jsx";
export { PasskeyPrompt } from "./PasskeyPrompt.jsx";
export { ManagePasskeys } from "./ManagePasskeys.jsx";
export { Passkey } from "./Passkey.jsx";

// Hook
export { usePasskey } from "./usePasskey.js";

// Framework-agnostic client + helpers
export { createPasskeyClient } from "./client.js";
export { PasskeyError, PasskeyErrorCode } from "./errors.js";
export { shouldShowPasskeyPrompt, resetPasskeyPrompt } from "./promptStorage.js";
export { friendlyError } from "./messages.js";
