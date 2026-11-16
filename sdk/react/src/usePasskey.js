import { useState, useEffect, useCallback, useMemo, useRef } from "react";
import { createPasskeyClient } from "./client.js";
import { usePasskeyHubConfig } from "./context.jsx";

/**
 * React hook for passkey registration and sign-in. Reads settings from
 * <PasskeyHubProvider>; any option passed here overrides them.
 *
 * @param {object}   [options]
 * @param {string}   [options.serviceUrl]
 * @param {string}   [options.appKey]
 * @param {Function} [options.getAuthToken]  () => your app's access token
 * @param {string}   [options.exchangeUrl]
 * @param {Function} [options.exchange]
 * @param {object}   [options.exchangeHeaders]
 * @param {string}   [options.exchangeCredentials]
 * @param {object}   [options.headers]
 * @param {Function} [options.onRegistered]  (result) => void
 * @param {Function} [options.onLoggedIn]    (loginResponse) => void
 * @param {Function} [options.onError]       (PasskeyError) => void
 */
export function usePasskey(options = {}) {
  const fromProvider = usePasskeyHubConfig();
  const merged = { ...fromProvider, ...options };
  const { serviceUrl, appKey, exchangeUrl, exchangeCredentials, getAuthToken, exchange } = merged;

  // keep the latest callbacks without re-creating the client every render
  const callbacks = useRef(merged);
  callbacks.current = merged;

  const headersKey = JSON.stringify(merged.headers || {});
  const exchangeHeadersKey = JSON.stringify(merged.exchangeHeaders || {});

  const client = useMemo(
    () =>
      createPasskeyClient({
        serviceUrl,
        appKey,
        exchangeUrl,
        exchangeCredentials,
        headers: JSON.parse(headersKey),
        exchangeHeaders: JSON.parse(exchangeHeadersKey),
        getAuthToken: getAuthToken ? () => callbacks.current.getAuthToken() : undefined,
        exchange: exchange ? (r) => callbacks.current.exchange(r) : undefined,
      }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [serviceUrl, appKey, exchangeUrl, exchangeCredentials, headersKey, exchangeHeadersKey, !!getAuthToken, !!exchange]
  );

  const [isSupported, setIsSupported] = useState(false);
  const [isPlatformAvailable, setIsPlatformAvailable] = useState(false);
  const [status, setStatus] = useState("idle"); // idle | loading | success | error
  const [action, setAction] = useState(null); // register | login
  const [error, setError] = useState(null);
  const [result, setResult] = useState(null);

  useEffect(() => {
    const supported = client.isSupported();
    setIsSupported(supported);
    if (supported) {
      client
        .isPlatformAvailable()
        .then(setIsPlatformAvailable)
        .catch(() => setIsPlatformAvailable(false));
    }
  }, [client]);

  const run = useCallback(async (kind, fn, successCb) => {
    setAction(kind);
    setStatus("loading");
    setError(null);
    try {
      const res = await fn();
      setResult(res);
      setStatus("success");
      if (successCb) successCb(res);
      return res;
    } catch (err) {
      setError(err);
      setStatus("error");
      if (callbacks.current.onError) callbacks.current.onError(err);
      throw err;
    }
  }, []);

  const register = useCallback(
    (overrides = {}) =>
      run("register", () => client.register(overrides), (res) => callbacks.current.onRegistered?.(res)),
    [client, run]
  );

  const login = useCallback(
    (overrides = {}) =>
      run("login", () => client.login(overrides), (res) => callbacks.current.onLoggedIn?.(res)),
    [client, run]
  );

  const reset = useCallback(() => {
    setStatus("idle");
    setAction(null);
    setError(null);
    setResult(null);
  }, []);

  return {
    register,
    login,
    reset,
    status,
    action,
    error,
    result,
    isLoading: status === "loading",
    isSupported,
    isPlatformAvailable,
    client,
  };
}

export default usePasskey;
