export declare const RESULT_TYPE: "passkeyhub-result+jwt";

export type PasskeyResultErrorCode =
  | "missing_result"
  | "invalid_result"
  | "keys_unavailable"
  | "expired_result"
  | "wrong_application"
  | "result_already_used";

export declare class PasskeyResultError extends Error {
  constructor(code: PasskeyResultErrorCode, message: string);
  code: PasskeyResultErrorCode;
}

export interface ReplayCache {
  /** true the first time a jti is seen, false on reuse. */
  markUsed(jti: string, expiresAtSeconds: number): boolean | Promise<boolean>;
}

export declare class InMemoryReplayCache implements ReplayCache {
  markUsed(jti: string, expiresAtSeconds: number): boolean;
}

export interface VerifiedPasskeyUser {
  /** The app's user ID, built by PasskeyHub's user_id_template (e.g. "client:CL123"). */
  externalUserId: string;
  /** The claims the template used (e.g. { client_id: "CL123" }). */
  attributes: Record<string, unknown>;
  credentialId?: string;
  claims: Record<string, unknown>;
}

export interface PasskeyHubVerifierOptions {
  issuer: string;
  appKey: string;
  jwksUrl?: string;
  replayCache?: ReplayCache;
  clockTolerance?: number;
  /** A jose key set (createLocalJWKSet / createRemoteJWKSet) instead of fetching jwksUrl. */
  jwks?: unknown;
}

export declare class PasskeyHubVerifier {
  constructor(options: PasskeyHubVerifierOptions);
  verify(result: string | undefined | null): Promise<VerifiedPasskeyUser>;
}

export interface PasskeyExchangeHandlerOptions<T = unknown> {
  verifier: PasskeyHubVerifier;
  login: (user: VerifiedPasskeyUser, req: any, res: any) => T | Promise<T>;
  /** Body field holding the result (default "passkey_result"). */
  field?: string;
  /** Success status (default 201). */
  status?: number;
}

export declare function passkeyExchangeHandler<T = unknown>(
  options: PasskeyExchangeHandlerOptions<T>
): (req: any, res: any, next: (error?: unknown) => void) => Promise<void>;
