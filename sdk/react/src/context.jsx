import React, { createContext, useContext } from "react";

const PasskeyHubContext = createContext({});

/**
 * Set PasskeyHub's settings once, around your app. Every passkey component and
 * usePasskey() reads them; props passed to a component override them.
 *
 *   <PasskeyHubProvider
 *     serviceUrl="https://passkeyhub.example.com"
 *     appKey="my-app"
 *     getAuthToken={() => localStorage.getItem("token")}
 *     exchangeUrl="https://api.example.com/auth/passkey/exchange"
 *   >
 *     <App />
 *   </PasskeyHubProvider>
 */
export function PasskeyHubProvider({ children, ...config }) {
  return <PasskeyHubContext.Provider value={config}>{children}</PasskeyHubContext.Provider>;
}

export function usePasskeyHubConfig() {
  return useContext(PasskeyHubContext);
}
