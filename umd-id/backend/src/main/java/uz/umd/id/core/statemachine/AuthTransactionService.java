package uz.umd.id.core.statemachine;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.entity.AuthTransaction;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.InvalidStateTransitionException;
import uz.umd.id.exception.ResourceNotFoundException;
import uz.umd.id.repository.AuthTransactionRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.UserRepository;
import uz.umd.id.util.CryptoUtils;

import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

@Service
public class AuthTransactionService {

    private static final Logger log = LoggerFactory.getLogger(AuthTransactionService.class);

    // States
    public static final String STATE_PENDING = "AUTHENTICATION_PENDING";
    public static final String STATE_CHALLENGE_ISSUED = "CHALLENGE_ISSUED";
    public static final String STATE_FACTOR1_VERIFIED = "FACTOR1_VERIFIED";
    public static final String STATE_FACTOR2_PENDING = "FACTOR2_PENDING";
    public static final String STATE_STEP_UP_PASSKEY_PENDING = "STEP_UP_PASSKEY_PENDING";
    public static final String STATE_FACTOR2_VERIFIED = "FACTOR2_VERIFIED";
    public static final String STATE_COMPLETED = "COMPLETED";
    public static final String STATE_FAILED = "FAILED";
    public static final String STATE_EXPIRED = "EXPIRED";
    public static final String STATE_LOCKED = "LOCKED";

    // Allowed transition map
    private static final Map<String, Set<String>> VALID_TRANSITIONS = Map.of(
            STATE_PENDING, Set.of(STATE_CHALLENGE_ISSUED, STATE_FACTOR1_VERIFIED, STATE_FACTOR2_PENDING, STATE_STEP_UP_PASSKEY_PENDING, STATE_FAILED, STATE_EXPIRED, STATE_LOCKED),
            STATE_CHALLENGE_ISSUED, Set.of(STATE_FACTOR1_VERIFIED, STATE_FACTOR2_PENDING, STATE_STEP_UP_PASSKEY_PENDING, STATE_FAILED, STATE_EXPIRED, STATE_LOCKED),
            STATE_FACTOR1_VERIFIED, Set.of(STATE_FACTOR2_PENDING, STATE_STEP_UP_PASSKEY_PENDING, STATE_COMPLETED, STATE_FAILED, STATE_EXPIRED),
            STATE_FACTOR2_PENDING, Set.of(STATE_FACTOR2_VERIFIED, STATE_FAILED, STATE_EXPIRED),
            STATE_STEP_UP_PASSKEY_PENDING, Set.of(STATE_FACTOR2_VERIFIED, STATE_COMPLETED, STATE_FAILED, STATE_EXPIRED, STATE_LOCKED),
            STATE_FACTOR2_VERIFIED, Set.of(STATE_COMPLETED, STATE_FAILED, STATE_EXPIRED),
            STATE_COMPLETED, Set.of(),
            STATE_FAILED, Set.of(),
            STATE_EXPIRED, Set.of(),
            STATE_LOCKED, Set.of()
    );

    private final AuthTransactionRepository transactionRepository;
    private final ProjectRepository projectRepository;
    private final UserRepository userRepository;

    public AuthTransactionService(
            AuthTransactionRepository transactionRepository,
            ProjectRepository projectRepository,
            UserRepository userRepository) {
        this.transactionRepository = transactionRepository;
        this.projectRepository = projectRepository;
        this.userRepository = userRepository;
    }

    @Transactional
    public AuthTransaction createTransaction(UUID projectId, UUID userId, String requiredPolicy, int ttlSeconds) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found: " + projectId));

        User user = null;
        if (userId != null) {
            user = userRepository.findById(userId).orElse(null);
        }

        String token = "txn_" + CryptoUtils.generateSecureToken(32);
        Instant expiresAt = Instant.now().plusSeconds(ttlSeconds > 0 ? ttlSeconds : 300);

        AuthTransaction transaction = new AuthTransaction(
                project, user, token, requiredPolicy != null ? requiredPolicy : "STANDARD", expiresAt
        );
        return transactionRepository.save(transaction);
    }

    @Transactional
    public AuthTransaction getValidTransaction(String transactionToken) {
        AuthTransaction txn = transactionRepository.findByTransactionToken(transactionToken)
                .orElseThrow(() -> new ResourceNotFoundException("Authentication transaction not found"));

        if (Instant.now().isAfter(txn.getExpiresAt())) {
            txn.setState(STATE_EXPIRED);
            transactionRepository.save(txn);
            throw new InvalidStateTransitionException("Authentication transaction has expired");
        }

        return txn;
    }

    @Transactional
    public AuthTransaction transitionTo(String transactionToken, String targetState) {
        AuthTransaction txn = getValidTransaction(transactionToken);
        String currentState = txn.getState();

        Set<String> allowedNextStates = VALID_TRANSITIONS.getOrDefault(currentState, Set.of());
        if (!allowedNextStates.contains(targetState)) {
            log.warn("Illegal state transition from {} to {} for transaction {}", currentState, targetState, transactionToken);
            throw new InvalidStateTransitionException("Cannot transition authentication state from " + currentState + " to " + targetState);
        }

        txn.setState(targetState);
        return transactionRepository.save(txn);
    }

    private static final Set<String> TERMINAL_STATES = Set.of(
            STATE_COMPLETED, STATE_FAILED, STATE_EXPIRED, STATE_LOCKED
    );

    @Transactional
    public AuthTransaction completeFactor1(String transactionToken) {
        AuthTransaction txn = getValidTransaction(transactionToken);
        if (TERMINAL_STATES.contains(txn.getState())) {
            throw new InvalidStateTransitionException("Transaction is in terminal state '" + txn.getState() + "' and cannot be replayed");
        }
        if (txn.isFactor1Completed()) {
            throw new InvalidStateTransitionException("Factor 1 has already been completed for this transaction");
        }
        txn.setFactor1Completed(true);

        boolean requiresSecondFactor = "HIGH_SECURITY".equalsIgnoreCase(txn.getRequiredPolicy()) ||
                                      "ADVANCED".equalsIgnoreCase(txn.getRequiredPolicy());

        if (requiresSecondFactor) {
            txn.setState(STATE_FACTOR1_VERIFIED);
            return transitionTo(transactionToken, STATE_FACTOR2_PENDING);
        } else {
            // STANDARD policy completed with single factor
            txn.setState(STATE_FACTOR1_VERIFIED);
            return transitionTo(transactionToken, STATE_COMPLETED);
        }
    }

    @Transactional
    public AuthTransaction completeFactor2(String transactionToken) {
        AuthTransaction txn = getValidTransaction(transactionToken);
        if (TERMINAL_STATES.contains(txn.getState())) {
            throw new InvalidStateTransitionException("Transaction is in terminal state '" + txn.getState() + "' and cannot be replayed");
        }
        if (!txn.isFactor1Completed()) {
            throw new InvalidStateTransitionException("Cannot complete factor 2 before factor 1 has been verified");
        }
        if (txn.isFactor2Completed()) {
            throw new InvalidStateTransitionException("Factor 2 has already been completed for this transaction");
        }

        txn.setFactor2Completed(true);
        txn.setState(STATE_FACTOR2_VERIFIED);
        return transitionTo(transactionToken, STATE_COMPLETED);
    }

    /**
     * Stage 4.4 Risk Fusion step-up transition routing borderline, missing-signal,
     * or out-of-distribution biometric attempts strictly into WebAuthn Passkey step-up.
     */
    @Transactional
    public AuthTransaction initiatePasskeyStepUp(String transactionToken, String riskReason) {
        AuthTransaction txn = getValidTransaction(transactionToken);
        if (TERMINAL_STATES.contains(txn.getState())) {
            throw new InvalidStateTransitionException("Transaction is in terminal state '" + txn.getState() + "'");
        }
        String current = txn.getState();
        Set<String> allowed = VALID_TRANSITIONS.getOrDefault(current, Set.of());
        if (!allowed.contains(STATE_STEP_UP_PASSKEY_PENDING)) {
            throw new InvalidStateTransitionException(
                    "Cannot transition authentication state from " + current + " to " + STATE_STEP_UP_PASSKEY_PENDING);
        }
        txn.setState(STATE_STEP_UP_PASSKEY_PENDING);
        if (riskReason != null && !riskReason.isBlank()) {
            txn.setMetadataJson("{\"stepUpReason\":\"" + riskReason.replace("\"", "") + "\"}");
        }
        return transactionRepository.save(txn);
    }

    /**
     * Completes a WebAuthn Passkey step-up factor after Stage 4.4 gated verification.
     */
    @Transactional
    public AuthTransaction completePasskeyStepUp(String transactionToken) {
        AuthTransaction txn = getValidTransaction(transactionToken);
        if (!STATE_STEP_UP_PASSKEY_PENDING.equals(txn.getState())) {
            throw new InvalidStateTransitionException(
                    "Transaction must be in STEP_UP_PASSKEY_PENDING, observed: " + txn.getState());
        }
        txn.setFactor2Completed(true);
        txn.setState(STATE_FACTOR2_VERIFIED);
        return transitionTo(transactionToken, STATE_COMPLETED);
    }
}
