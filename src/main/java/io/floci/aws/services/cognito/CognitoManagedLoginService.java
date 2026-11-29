package io.floci.aws.services.cognito;

import io.floci.aws.core.common.AwsException;
import io.floci.aws.services.cognito.model.CognitoAuthenticationContext;
import io.floci.aws.services.cognito.model.CognitoAuthorizationCode;
import io.floci.aws.services.cognito.model.CognitoManagedLoginSession;
import io.floci.aws.services.cognito.model.CognitoUser;
import io.floci.aws.services.cognito.model.UserPoolClient;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Managed login for a pool's own users: signs a user in with their password or an emailed code, keeps
 * the browser's session, and issues the authorization codes that {@code /oauth2/token} redeems.
 * {@link CognitoFederationService} does the same for users of an external identity provider.
 */
@ApplicationScoped
public class CognitoManagedLoginService {

    /** AWS: "The authorization code is valid for five minutes." */
    private static final Duration AUTHORIZATION_CODE_LIFETIME = Duration.ofMinutes(5);
    /** How long AWS keeps a managed login session. */
    static final Duration SESSION_LIFETIME = Duration.ofHours(1);
    /** The first factors of choice-based sign-in that the sign-in page offers, in the order it lists them. */
    private static final List<String> CHOICE_BASED_FACTORS = List.of("PASSWORD", "EMAIL_OTP", "SMS_OTP", "WEB_AUTHN");

    private static final Logger LOG = Logger.getLogger(CognitoManagedLoginService.class);

    private final CognitoService cognitoService;
    private final CognitoFederationStateStore stateStore;
    private final Clock clock;
    private final ConcurrentHashMap<String, PendingStepUp> pendingStepUps = new ConcurrentHashMap<>();

    public record StepUpChallenge(String name, String session, String username) {}

    private record PendingStepUp(String browserSessionId, String clientId, String username, String challengeName,
                                 int targetLevel, Instant expiresAt) {}

    @Inject
    public CognitoManagedLoginService(CognitoService cognitoService, CognitoFederationStateStore stateStore,
                                      Clock clock) {
        this.cognitoService = cognitoService;
        this.stateStore = stateStore;
        this.clock = clock;
    }

    /**
     * Signs a user in to the client's pool with their password and opens a session for them.
     *
     * @return the session's id, the value of the browser's session cookie
     * @throws AwsException when the user cannot sign in, with the reason in its message
     */
    public String signIn(UserPoolClient client, String username, String password) {
        return openSession(client, cognitoService.authenticateManagedLogin(client, username, password),
                CognitoAuthenticationContext.of("pwd"));
    }

    /**
     * The factors the sign-in page offers after the username, the same for every username, or an empty
     * list when the page is the plain username and password form. Choice-based sign-in applies when the
     * pool's sign-in policy allows EMAIL_OTP and the client allows USER_AUTH; the page offers the
     * policy's PASSWORD and EMAIL_OTP.
     */
    public List<String> choiceBasedFactors(UserPoolClient client) {
        List<String> allowed = cognitoService.managedLoginFirstFactors(client);
        if (!allowed.contains("EMAIL_OTP") && !allowed.contains("SMS_OTP") && !allowed.contains("WEB_AUTHN")) {
            return List.of();
        }
        return CHOICE_BASED_FACTORS.stream().filter(allowed::contains).toList();
    }

    /**
     * Emails the user a sign-in code through the USER_AUTH EMAIL_OTP challenge. A username that no code
     * can sign in, because it is unknown, cannot sign in, or has no verified email, is sent nothing but
     * gets a session all the same.
     *
     * @return the USER_AUTH session that {@link #signInWithEmailCode} answers
     */
    public String sendEmailCode(UserPoolClient client, String username) {
        return cognitoService.startManagedLoginEmailOtp(client, username);
    }

    public String sendSignInCode(UserPoolClient client, String username, String challenge) {
        return cognitoService.startManagedLoginOtp(client, username, challenge);
    }

    /**
     * Signs the user of a USER_AUTH EMAIL_OTP session in with the code they were sent, and opens a
     * session for them. Only a wrong or expired code ({@code CodeMismatchException} or
     * {@code ExpiredCodeException}) leaves the USER_AUTH session for another try; after any other
     * failure it is spent or gone.
     *
     * @return the session's id, the value of the browser's session cookie
     * @throws AwsException when the code is wrong or the user cannot sign in, with the reason in its message
     */
    public String signInWithEmailCode(UserPoolClient client, String userAuthSession, String code) {
        return openSession(client, cognitoService.completeManagedLoginEmailOtp(client, userAuthSession, code),
                CognitoAuthenticationContext.of("email_otp"));
    }

    public String signInWithCode(UserPoolClient client, String userAuthSession, String code, String challenge) {
        return openSession(client, cognitoService.completeManagedLoginOtp(client, userAuthSession, code, challenge),
                CognitoAuthenticationContext.of("SMS_OTP".equals(challenge) ? "sms" : "email_otp"));
    }

    public record PasskeyChallenge(String session, String options) {}

    public PasskeyChallenge startPasskey(UserPoolClient client, String username) {
        Map<String, Object> challenge = cognitoService.startManagedLoginWebAuthn(client, username);
        Map<?, ?> parameters = (Map<?, ?>) challenge.get("ChallengeParameters");
        return new PasskeyChallenge((String) challenge.get("Session"),
                (String) parameters.get("CREDENTIAL_REQUEST_OPTIONS"));
    }

    public String signInWithPasskey(UserPoolClient client, String session, String credential) {
        CognitoAuthFlowHandler.ManagedWebAuthnResult verified = cognitoService.completeManagedLoginWebAuthn(client,
                session, credential);
        return openSession(client, verified.user(), CognitoAuthenticationContext.of(verified.method()));
    }

    private String openSession(UserPoolClient client, CognitoUser user, CognitoAuthenticationContext context) {
        Instant signedInAt = clock.instant();
        return stateStore.putSession(new CognitoManagedLoginSession(
                client.getUserPoolId(), user.getUsername(), signedInAt, signedInAt.plus(SESSION_LIFETIME), context));
    }

    /**
     * Issues an authorization code to the user of the browser's session, or nothing when there is
     * no session for the client's pool. Every pool's session travels in the same cookie on Floci's
     * own host, so a session of one pool must never sign its user in to another. The code keeps the
     * session's sign-in time, so its tokens carry the {@code auth_time} of the sign-in, not of this
     * request.
     *
     * @param grantedScopes the scopes the authorization request was granted, which the code keeps
     */
    public Optional<String> issueAuthorizationCode(String sessionId, UserPoolClient client, String redirectUri,
                                                   List<String> grantedScopes, String nonce, String codeChallenge) {
        Optional<CognitoManagedLoginSession> session = currentSession(sessionId, client);
        if (session.isEmpty()) {
            return Optional.empty();
        }
        CognitoAuthorizationCode code = new CognitoAuthorizationCode(client.getUserPoolId(), client.getClientId(),
                session.get().username(), redirectUri, grantedScopes, nonce, codeChallenge,
                session.get().authTime(), clock.instant().plus(AUTHORIZATION_CODE_LIFETIME), session.get().context());
        return Optional.of(stateStore.putAuthorizationCode(code));
    }

    public boolean sessionMeets(String sessionId, UserPoolClient client, int targetLevel, long maxAgeSeconds,
                                boolean freshlyAuthenticated) {
        return firstMetLevel(sessionId, client, List.of(targetLevel), maxAgeSeconds, freshlyAuthenticated)
                .isPresent();
    }

    /**
     * The first of {@code levels} the browser's session meets, reading the session once, or empty when it
     * meets none or is older than {@code maxAgeSeconds}. Level 0 asks for no assurance.
     */
    public OptionalInt firstMetLevel(String sessionId, UserPoolClient client, List<Integer> levels,
                                     long maxAgeSeconds, boolean freshlyAuthenticated) {
        Optional<CognitoManagedLoginSession> session = currentSession(sessionId, client);
        if (session.isEmpty()) {
            return OptionalInt.empty();
        }
        CognitoManagedLoginSession authenticated = session.get();
        boolean fresh = freshlyAuthenticated || maxAgeSeconds == Long.MAX_VALUE
                || maxAgeSeconds > 0L && clock.instant().getEpochSecond()
                        - authenticated.authTime().getEpochSecond() <= maxAgeSeconds;
        if (!fresh) {
            return OptionalInt.empty();
        }
        int achieved = authenticated.context() == null ? 0 : authenticated.context().level();
        for (int level : levels) {
            if (level <= 0 || achieved >= level) {
                return OptionalInt.of(level);
            }
        }
        return OptionalInt.empty();
    }

    public Optional<StepUpChallenge> startStepUp(String sessionId, UserPoolClient client, int targetLevel) {
        pendingStepUps.entrySet().removeIf(entry -> !entry.getValue().expiresAt().isAfter(clock.instant()));
        Optional<CognitoManagedLoginSession> session = currentSession(sessionId, client);
        if (session.isEmpty() || session.get().context() == null
                || session.get().context().level() >= targetLevel) {
            return Optional.empty();
        }
        CognitoManagedLoginSession current = session.get();
        CognitoUser user = cognitoService.adminGetUser(client.getUserPoolId(), current.username());
        Optional<Map<String, Object>> started = cognitoService.startManagedLoginStepUp(client, user,
                current.context(), targetLevel);
        if (started.isEmpty()) {
            return Optional.empty();
        }
        Map<String, Object> challenge = started.get();
        String challengeSession = (String) challenge.get("Session");
        pendingStepUps.put(challengeSession, new PendingStepUp(sessionId, client.getClientId(), current.username(),
                (String) challenge.get("ChallengeName"), targetLevel,
                clock.instant().plus(Duration.ofMinutes(client.getAuthSessionValidity()))));
        return Optional.of(new StepUpChallenge((String) challenge.get("ChallengeName"), challengeSession,
                current.username()));
    }

    public boolean needsPasswordStepUp(String sessionId, UserPoolClient client, int targetLevel) {
        return currentSession(sessionId, client).filter(session -> session.context() != null
                && session.context().level() < targetLevel
                && !session.context().methods().contains("pwd")
                && (session.context().methods().contains("sms")
                        || session.context().methods().contains("email_otp"))).isPresent();
    }

    public void completePasswordStepUp(String sessionId, UserPoolClient client, String password) {
        if (password == null || password.isEmpty()) {
            throw new AwsException("InvalidParameterException", "Password is required", 400);
        }
        CognitoManagedLoginSession current = currentSession(sessionId, client)
                .orElseThrow(() -> new AwsException("NotAuthorizedException", "Step-up session is invalid", 400));
        if (current.context() == null || current.context().methods().contains("pwd")) {
            throw new AwsException("NotAuthorizedException", "Step-up session is invalid", 400);
        }
        CognitoUser user = cognitoService.authenticateManagedLogin(client, current.username(), password);
        if (!user.getUsername().equals(current.username())) {
            throw new AwsException("NotAuthorizedException", "Step-up session does not match user", 400);
        }
        CognitoManagedLoginSession updated = new CognitoManagedLoginSession(client.getUserPoolId(),
                current.username(), clock.instant(), current.expiresAt(), current.context().withFactor("pwd"));
        if (!stateStore.replaceSession(sessionId, current, updated)) {
            throw new AwsException("NotAuthorizedException", "Step-up session is invalid", 400);
        }
    }

    public boolean completeStepUp(String browserSessionId, UserPoolClient client, String challengeSession,
                                  String challengeName, String code) {
        PendingStepUp pending = pendingStepUps.get(challengeSession);
        Optional<CognitoManagedLoginSession> current = currentSession(browserSessionId, client);
        if (pending == null || current.isEmpty() || !pending.browserSessionId().equals(browserSessionId)
                || !pending.clientId().equals(client.getClientId())
                || !pending.username().equals(current.get().username())
                || !pending.expiresAt().isAfter(clock.instant())) {
            throw new AwsException("NotAuthorizedException", "Step-up session is invalid", 400);
        }
        if (!pending.challengeName().equals(challengeName)) {
            throw new AwsException("NotAuthorizedException", "Step-up challenge is invalid", 400);
        }
        CognitoAuthenticationContext context = cognitoService.completeManagedLoginStepUp(client,
                current.get().username(), challengeName, challengeSession, code);
        if (context.level() < pending.targetLevel()) {
            throw new AwsException("NotAuthorizedException", "Requested authentication level is unavailable", 400);
        }
        if (!pendingStepUps.remove(challengeSession, pending)) {
            throw new AwsException("NotAuthorizedException", "Step-up session is invalid", 400);
        }
        CognitoManagedLoginSession upgraded = new CognitoManagedLoginSession(client.getUserPoolId(),
                current.get().username(), clock.instant(), current.get().expiresAt(), context);
        if (!stateStore.replaceSession(browserSessionId, current.get(), upgraded)) {
            throw new AwsException("NotAuthorizedException", "Step-up session is invalid", 400);
        }
        return true;
    }

    private Optional<CognitoManagedLoginSession> currentSession(String sessionId, UserPoolClient client) {
        Optional<CognitoManagedLoginSession> session = stateStore.findSession(sessionId)
                .filter(candidate -> candidate.userPoolId().equals(client.getUserPoolId()));
        if (session.isPresent() && !canStillSignIn(session.get())) {
            stateStore.deleteSession(sessionId);
            return Optional.empty();
        }
        return session;
    }

    /**
     * Ends the browser's session in the pool, and says whether its cookie can go too: not while it
     * holds a live session of another pool, which is not this pool's to end.
     */
    public boolean signOut(String sessionId, String userPoolId) {
        Optional<CognitoManagedLoginSession> session = stateStore.findSession(sessionId);
        if (session.isPresent() && !session.get().userPoolId().equals(userPoolId)) {
            return false;
        }
        stateStore.deleteSession(sessionId);
        return true;
    }

    /** A session outlives neither its user nor AdminDisableUser, after which the user cannot sign in. */
    private boolean canStillSignIn(CognitoManagedLoginSession session) {
        try {
            return cognitoService.adminGetUser(session.userPoolId(), session.username()).isEnabled();
        } catch (AwsException e) {
            LOG.debugv("Ending the managed login session of {0} in pool {1}: {2}",
                    session.username(), session.userPoolId(), e.getMessage());
            return false;
        }
    }
}
