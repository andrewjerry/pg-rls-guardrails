export type RlsErrorCode =
  | 'INVALID_SETTING_NAME'
  | 'INVALID_FUNCTION_NAME'
  | 'MISSING_TENANT_ID'
  | 'INVALID_RATE_LIMIT_CONFIG'
  | 'UNSAFE_DATABASE_ROLE'
  | 'ROLE_CHECK_FAILED';

export class RlsConfigurationError extends Error {
  public readonly code: RlsErrorCode;

  public constructor(code: RlsErrorCode, message: string) {
    super(message);
    this.name = 'RlsConfigurationError';
    this.code = code;
  }
}
