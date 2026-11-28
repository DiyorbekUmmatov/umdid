package uz.umd.id.biometric.pad.stream;

import uz.umd.id.exception.ApiException;

/**
 * Thrown when cluster-wide per-tenant distributed concurrency quota (&lt;= 4 valid leases) is saturated (HTTP 429).
 */
public class TenantConcurrencyLimitException extends ApiException {

    public TenantConcurrencyLimitException(String message) {
        super(message);
    }
}
