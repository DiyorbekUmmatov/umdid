package uz.umd.id.biometric.policy;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Cryptographic trust anchor registry for Stage 4.5 biometric evaluation-gate authorities.
 * <p>
 * Security properties:
 * - Zero hardcoded private or default production public keys; empty configuration fails closed.
 * - Uses JDK 21 native Ed25519 X.509 SPKI public keys indexed by immutable {@code keyId}.
 * - Supports seamless key rotation (multiple non-revoked active keys) and permanent key revocation.
 */
@Component
public class EvaluationAuthorityKeyRegistry {

    private static final Logger log = LoggerFactory.getLogger(EvaluationAuthorityKeyRegistry.class);
    private static final String ALGORITHM_ED25519 = "Ed25519";

    private final ConcurrentHashMap<String, PublicKey> trustedKeys = new ConcurrentHashMap<>();
    private final Set<String> revokedKeyIds = ConcurrentHashMap.newKeySet();

    public EvaluationAuthorityKeyRegistry() {
    }

    @Autowired
    public EvaluationAuthorityKeyRegistry(
            @Value("#{${app.stage45.evaluation-authority.trusted-public-keys:{}}}") Map<String, String> configuredKeys,
            @Value("${app.stage45.evaluation-authority.revoked-key-ids:}") Set<String> configuredRevokedIds) {
        if (configuredRevokedIds != null) {
            for (String rev : configuredRevokedIds) {
                if (rev != null && !rev.isBlank()) {
                    revokedKeyIds.add(rev.trim());
                }
            }
        }
        if (configuredKeys != null) {
            for (Map.Entry<String, String> entry : configuredKeys.entrySet()) {
                if (entry.getKey() != null && !entry.getKey().isBlank()
                        && entry.getValue() != null && !entry.getValue().isBlank()) {
                    String keyId = entry.getKey().trim();
                    if (!revokedKeyIds.contains(keyId)) {
                        registerTrustedPublicKeyBase64(keyId, entry.getValue().trim());
                    } else {
                        log.warn("Skipped loading revoked Stage 4.5 evaluation authority keyId={}", keyId);
                    }
                }
            }
        }
        log.info("Initialized Stage 4.5 EvaluationAuthorityKeyRegistry (activeKeys={}, revokedKeys={})",
                trustedKeys.size(), revokedKeyIds.size());
    }

    public void registerTrustedPublicKeyBase64(String keyId, String spkiBase64) {
        if (keyId == null || keyId.isBlank()) {
            throw new IllegalArgumentException("Evaluation authority keyId must not be blank");
        }
        String normalizedId = keyId.trim();
        if (revokedKeyIds.contains(normalizedId)) {
            throw new EvaluationGateSignatureException(
                    "EVALUATION_KEY_REVOKED",
                    "Cannot trust permanently revoked evaluation authority key: " + normalizedId);
        }
        try {
            byte[] der = Base64.getDecoder().decode(spkiBase64.trim());
            PublicKey pub = KeyFactory.getInstance(ALGORITHM_ED25519).generatePublic(new X509EncodedKeySpec(der));
            trustedKeys.put(normalizedId, pub);
        } catch (Exception ex) {
            throw new IllegalArgumentException("Invalid Ed25519 SPKI public key for keyId=" + normalizedId, ex);
        }
    }

    public void registerTrustedPublicKey(String keyId, PublicKey publicKey) {
        if (keyId == null || keyId.isBlank() || publicKey == null) {
            throw new IllegalArgumentException("Evaluation authority keyId and publicKey are required");
        }
        String normalizedId = keyId.trim();
        if (revokedKeyIds.contains(normalizedId)) {
            throw new EvaluationGateSignatureException(
                    "EVALUATION_KEY_REVOKED",
                    "Cannot trust permanently revoked evaluation authority key: " + normalizedId);
        }
        if (!ALGORITHM_ED25519.equalsIgnoreCase(publicKey.getAlgorithm())
                && !"EdDSA".equalsIgnoreCase(publicKey.getAlgorithm())) {
            throw new IllegalArgumentException("Unsupported evaluation authority key algorithm: " + publicKey.getAlgorithm());
        }
        trustedKeys.put(normalizedId, publicKey);
    }

    public void revokeKey(String keyId) {
        if (keyId == null || keyId.isBlank()) {
            return;
        }
        String normalizedId = keyId.trim();
        revokedKeyIds.add(normalizedId);
        trustedKeys.remove(normalizedId);
        log.warn("Revoked Stage 4.5 evaluation authority keyId={}", normalizedId);
    }

    public void unregisterKey(String keyId) {
        if (keyId != null && !keyId.isBlank()) {
            String normalizedId = keyId.trim();
            trustedKeys.remove(normalizedId);
            revokedKeyIds.remove(normalizedId);
        }
    }

    public boolean isKeyActive(String keyId) {
        if (keyId == null || keyId.isBlank()) {
            return false;
        }
        String normalizedId = keyId.trim();
        return !revokedKeyIds.contains(normalizedId) && trustedKeys.containsKey(normalizedId);
    }

    public Set<String> getActiveKeyIds() {
        return Collections.unmodifiableSet(new HashSet<>(trustedKeys.keySet()));
    }

    public Set<String> getRevokedKeyIds() {
        return Collections.unmodifiableSet(new HashSet<>(revokedKeyIds));
    }

    public void verifyDetachedSignature(String keyId, byte[] canonicalPayload, String signatureBase64) {
        if (trustedKeys.isEmpty()) {
            throw new EvaluationGateSignatureException(
                    "EVALUATION_AUTHORITY_UNCONFIGURED",
                    "No trusted Stage 4.5 evaluation authority verification keys are pinned; failing closed.");
        }
        if (keyId == null || keyId.isBlank()) {
            throw new EvaluationGateSignatureException(
                    "EVALUATION_GATE_SIGNATURE_INVALID",
                    "Evaluation authority keyId is required.");
        }
        String normalizedId = keyId.trim();
        if (revokedKeyIds.contains(normalizedId)) {
            throw new EvaluationGateSignatureException(
                    "EVALUATION_KEY_REVOKED",
                    "Evaluation authority key '" + normalizedId + "' has been revoked.");
        }
        PublicKey publicKey = trustedKeys.get(normalizedId);
        if (publicKey == null) {
            throw new EvaluationGateSignatureException(
                    "EVALUATION_KEY_UNTRUSTED",
                    "Unknown or unpinned evaluation authority keyId: " + normalizedId);
        }
        if (signatureBase64 == null || signatureBase64.isBlank()) {
            throw new EvaluationGateSignatureException(
                    "EVALUATION_GATE_SIGNATURE_INVALID",
                    "Detached Ed25519 evaluation attestation signature is required.");
        }

        byte[] sigBytes;
        try {
            sigBytes = Base64.getDecoder().decode(signatureBase64.trim());
        } catch (IllegalArgumentException e) {
            throw new EvaluationGateSignatureException(
                    "EVALUATION_GATE_SIGNATURE_INVALID",
                    "Malformed Base64 attestation signature.");
        }

        try {
            Signature verifier = Signature.getInstance(ALGORITHM_ED25519);
            verifier.initVerify(publicKey);
            verifier.update(canonicalPayload);
            if (!verifier.verify(sigBytes)) {
                throw new EvaluationGateSignatureException(
                        "EVALUATION_GATE_SIGNATURE_INVALID",
                        "Detached Ed25519 evaluation gate signature verification failed.");
            }
        } catch (EvaluationGateSignatureException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new EvaluationGateSignatureException(
                    "EVALUATION_GATE_SIGNATURE_INVALID",
                    "Cryptographic verification of evaluation gate attestation failed.");
        }
    }

    public boolean verifyQuietly(String keyId, String canonicalPayloadUtf8, String signatureBase64) {
        try {
            verifyDetachedSignature(keyId, canonicalPayloadUtf8.getBytes(StandardCharsets.UTF_8), signatureBase64);
            return true;
        } catch (RuntimeException ex) {
            return false;
        }
    }

    public Map<String, PublicKey> snapshotActiveKeys() {
        return Collections.unmodifiableMap(new HashMap<>(trustedKeys));
    }
}
