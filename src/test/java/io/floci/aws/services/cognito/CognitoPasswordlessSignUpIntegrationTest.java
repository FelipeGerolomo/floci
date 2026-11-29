package io.floci.aws.services.cognito;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.floci.aws.testing.MutableClock;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.floci.aws.testutil.SesMailbox;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.services.cognito.CognitoRestAssuredUtils.cognitoAction;
import static io.floci.aws.services.cognito.CognitoRestAssuredUtils.cognitoJson;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Self-service passwordless sign-up over the JSON 1.1 wire protocol: a {@code SignUp} without a
 * password holds no password.
 */
@QuarkusTest
class CognitoPasswordlessSignUpIntegrationTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String PASSWORD = "Passw0rd!Local";

    @Inject
    MutableClock clock;

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @AfterEach
    void resetClock() {
        clock.reset();
    }

    // ──────────────────────────── GetUserAuthFactors and the password ────────────────────────────

    @Test
    void signUpWithoutPasswordHoldsNoPassword() throws Exception {
        Pool pool = passwordlessPool();
        String username = signUpAndConfirm(pool, null);

        String accessToken = signInWithEmailOtp(pool, username);

        cognitoAction("GetUserAuthFactors", accessTokenBody(accessToken)).then().statusCode(200)
                .body("ConfiguredUserAuthFactors", contains("EMAIL_OTP"));
    }

    @Test
    void blankPasswordIsTheSameAsNone() throws Exception {
        Pool pool = passwordlessPool();
        String username = "blank-" + UUID.randomUUID();
        cognitoJson("SignUp", """
                {"ClientId":"%s","Username":"%s","Password":"",
                 "UserAttributes":[{"Name":"email","Value":"%s"}]}
                """.formatted(pool.clientId(), username, email(username)));
        confirm(pool, username, latestCode(email(username)), null);

        String accessToken = signInWithEmailOtp(pool, username);

        cognitoAction("GetUserAuthFactors", accessTokenBody(accessToken)).then().statusCode(200)
                .body("ConfiguredUserAuthFactors", contains("EMAIL_OTP"));
    }

    @Test
    void signUpWithoutPasswordIsRefusedWhenThePoolOffersNoPasswordlessFactor() throws Exception {
        String poolId = createPool("[\"PASSWORD\"]");
        String clientId = createClient(poolId);
        String username = "nopass-" + UUID.randomUUID();
        cognitoAction("SignUp", """
                {"ClientId":"%s","Username":"%s","UserAttributes":[{"Name":"email","Value":"%s"}]}
                """.formatted(clientId, username, email(username)))
                .then().statusCode(400).body("__type", equalTo("InvalidParameterException"));
    }

    @Test
    void preferredPasswordForAUserWithoutOneOffersOnlyEmailOtp() throws Exception {
        Pool pool = passwordlessPool();
        String username = signUpAndConfirm(pool, null);

        JsonNode challenge = cognitoJson("InitiateAuth", """
                {"ClientId":"%s","AuthFlow":"USER_AUTH",
                 "AuthParameters":{"USERNAME":"%s","PREFERRED_CHALLENGE":"PASSWORD","PASSWORD":"%s"}}
                """.formatted(pool.clientId(), username, PASSWORD));

        assertEquals("SELECT_CHALLENGE", challenge.path("ChallengeName").asText());
        assertEquals("[\"EMAIL_OTP\"]", challenge.path("AvailableChallenges").toString());
        assertFalse(challenge.has("AuthenticationResult"));
    }

    @Test
    void changePasswordWithoutPreviousPasswordGivesAPasswordFactor() throws Exception {
        Pool pool = passwordlessPool();
        String username = signUpAndConfirm(pool, null);
        String accessToken = signInWithEmailOtp(pool, username);

        cognitoAction("ChangePassword", """
                {"AccessToken":"%s","ProposedPassword":"%s"}
                """.formatted(accessToken, PASSWORD)).then().statusCode(200);

        cognitoAction("GetUserAuthFactors", accessTokenBody(accessToken)).then().statusCode(200)
                .body("ConfiguredUserAuthFactors", contains("PASSWORD", "EMAIL_OTP"));
        JsonNode tokens = cognitoJson("InitiateAuth", """
                {"ClientId":"%s","AuthFlow":"USER_AUTH",
                 "AuthParameters":{"USERNAME":"%s","PREFERRED_CHALLENGE":"PASSWORD","PASSWORD":"%s"}}
                """.formatted(pool.clientId(), username, PASSWORD)).path("AuthenticationResult");
        assertEquals("[\"pwd\"]", claims(tokens.path("AccessToken").asText()).path("amr").toString());
    }

    @Test
    void changePasswordNeedsThePreviousPasswordOnceTheUserHasOne() throws Exception {
        Pool pool = passwordlessPool();
        String username = signUpAndConfirm(pool, null);
        String accessToken = signInWithEmailOtp(pool, username);
        cognitoAction("ChangePassword", """
                {"AccessToken":"%s","ProposedPassword":"%s"}
                """.formatted(accessToken, PASSWORD)).then().statusCode(200);

        cognitoAction("ChangePassword", """
                {"AccessToken":"%s","ProposedPassword":"Another1!Pass"}
                """.formatted(accessToken))
                .then().statusCode(400).body("__type", equalTo("NotAuthorizedException"));
        cognitoAction("ChangePassword", """
                {"AccessToken":"%s","PreviousPassword":"%s","ProposedPassword":"Another1!Pass"}
                """.formatted(accessToken, PASSWORD)).then().statusCode(200);
    }

    @Test
    void adminSetUserPasswordAndNewPasswordRequiredGiveAPasswordFactor() throws Exception {
        Pool pool = passwordlessPool();
        String username = signUpAndConfirm(pool, null);
        String accessToken = signInWithEmailOtp(pool, username);

        cognitoAction("AdminSetUserPassword", """
                {"UserPoolId":"%s","Username":"%s","Password":"Temp0rary!Pass","Permanent":false}
                """.formatted(pool.poolId(), username)).then().statusCode(200);
        cognitoAction("GetUserAuthFactors", accessTokenBody(accessToken)).then().statusCode(200)
                .body("ConfiguredUserAuthFactors", contains("PASSWORD", "EMAIL_OTP"));

        JsonNode newPassword = cognitoJson("InitiateAuth", """
                {"ClientId":"%s","AuthFlow":"USER_AUTH",
                 "AuthParameters":{"USERNAME":"%s","PREFERRED_CHALLENGE":"PASSWORD","PASSWORD":"Temp0rary!Pass"}}
                """.formatted(pool.clientId(), username));
        assertEquals("NEW_PASSWORD_REQUIRED", newPassword.path("ChallengeName").asText());
        JsonNode tokens = cognitoJson("RespondToAuthChallenge", """
                {"ClientId":"%s","ChallengeName":"NEW_PASSWORD_REQUIRED","Session":"%s",
                 "ChallengeResponses":{"USERNAME":"%s","NEW_PASSWORD":"%s"}}
                """.formatted(pool.clientId(), newPassword.path("Session").asText(), username, PASSWORD))
                .path("AuthenticationResult");
        cognitoAction("GetUserAuthFactors", accessTokenBody(tokens.path("AccessToken").asText()))
                .then().statusCode(200).body("ConfiguredUserAuthFactors", contains("PASSWORD", "EMAIL_OTP"));
    }

    @Test
    void confirmForgotPasswordGivesAPasswordFactor() throws Exception {
        Pool pool = passwordlessPool();
        String username = signUpAndConfirm(pool, null);
        String accessToken = signInWithEmailOtp(pool, username);

        cognitoAction("ForgotPassword", """
                {"ClientId":"%s","Username":"%s"}
                """.formatted(pool.clientId(), username)).then().statusCode(200);
        cognitoAction("ConfirmForgotPassword", """
                {"ClientId":"%s","Username":"%s","ConfirmationCode":"%s","Password":"%s"}
                """.formatted(pool.clientId(), username, latestCode(email(username)), PASSWORD))
                .then().statusCode(200);

        cognitoAction("GetUserAuthFactors", accessTokenBody(accessToken)).then().statusCode(200)
                .body("ConfiguredUserAuthFactors", contains("PASSWORD", "EMAIL_OTP"));
    }

    // ──────────────────────────── helpers ────────────────────────────

    private record Pool(String poolId, String clientId) {}

    private static Pool passwordlessPool() throws Exception {
        String poolId = createPool("[\"PASSWORD\",\"EMAIL_OTP\"]");
        return new Pool(poolId, createClient(poolId));
    }

    private static String createPool(String firstFactors) throws Exception {
        return cognitoJson("CreateUserPool", """
                {"PoolName":"PasswordlessSignUp","UserPoolTier":"ESSENTIALS","AutoVerifiedAttributes":["email"],
                 "Policies":{"SignInPolicy":{"AllowedFirstAuthFactors":%s}}}
                """.formatted(firstFactors)).path("UserPool").path("Id").asText();
    }

    private static String createClient(String poolId) throws Exception {
        return cognitoJson("CreateUserPoolClient", """
                {"UserPoolId":"%s","ClientName":"passwordless-app",
                 "ExplicitAuthFlows":["ALLOW_USER_AUTH","ALLOW_REFRESH_TOKEN_AUTH"],
                 "PreventUserExistenceErrors":"ENABLED"}
                """.formatted(poolId)).path("UserPoolClient").path("ClientId").asText();
    }

    private static String email(String username) {
        return username + "@example.com";
    }

    private static JsonNode signUp(Pool pool, String username) throws Exception {
        return cognitoJson("SignUp", """
                {"ClientId":"%s","Username":"%s","UserAttributes":[{"Name":"email","Value":"%s"}]}
                """.formatted(pool.clientId(), username, email(username)));
    }

    private static JsonNode confirm(Pool pool, String username, String code, String session) throws Exception {
        String sessionField = session == null ? "" : ",\"Session\":\"" + session + "\"";
        return cognitoJson("ConfirmSignUp", """
                {"ClientId":"%s","Username":"%s","ConfirmationCode":"%s"%s}
                """.formatted(pool.clientId(), username, code, sessionField));
    }

    /** Signs a new user up without a password and confirms them, optionally with the sign-up session. */
    private static String signUpAndConfirm(Pool pool, String session) throws Exception {
        String username = "user-" + UUID.randomUUID();
        signUp(pool, username);
        confirm(pool, username, latestCode(email(username)), session);
        return username;
    }

    private static String signInWithEmailOtp(Pool pool, String username) throws Exception {
        JsonNode challenge = cognitoJson("InitiateAuth", """
                {"ClientId":"%s","AuthFlow":"USER_AUTH",
                 "AuthParameters":{"USERNAME":"%s","PREFERRED_CHALLENGE":"EMAIL_OTP"}}
                """.formatted(pool.clientId(), username));
        assertEquals("EMAIL_OTP", challenge.path("ChallengeName").asText());
        String code = CognitoCodes.emailSignInCode(latestBody(email(username)));
        return cognitoJson("RespondToAuthChallenge", """
                {"ClientId":"%s","ChallengeName":"EMAIL_OTP","Session":"%s",
                 "ChallengeResponses":{"USERNAME":"%s","EMAIL_OTP_CODE":"%s"}}
                """.formatted(pool.clientId(), challenge.path("Session").asText(), username, code))
                .path("AuthenticationResult").path("AccessToken").asText();
    }

    private static String latestBody(String recipient) {
        JsonNode messages = SesMailbox.messagesTo(recipient);
        assertTrue(messages.isArray() && !messages.isEmpty(), "a message should have been sent to " + recipient);
        return messages.get(messages.size() - 1).path("Body").path("text_part").asText();
    }

    private static String latestCode(String recipient) {
        return CognitoCodes.sixDigitCode(latestBody(recipient));
    }

    private static String accessTokenBody(String accessToken) {
        return "{\"AccessToken\":\"" + accessToken + "\"}";
    }

    private static JsonNode claims(String jwt) throws Exception {
        return MAPPER.readTree(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]));
    }
}
