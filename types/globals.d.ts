// Extra fields this code base attaches to Error objects (an HTTP status for
// the broker answer, or a flag a caller tests). Only for `tsc --noEmit`.
interface Error {
  status?: number;
  code?: string;
  authExpired?: boolean;
  invalidPassphrase?: boolean;
  kdfOverLimit?: boolean;
  md5Mismatch?: boolean;
  postAuthValidation?: boolean;
  preProofError?: unknown;
  readOnly?: boolean;
  remoteKdfOverLimit?: boolean;
  remoteMasterKeyMismatch?: boolean;
  syncTimeout?: boolean;
  vaultChanging?: boolean;
  unverifiedBootstrap?: boolean;
}
