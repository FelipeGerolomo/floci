package com.floci.test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.cognitoidentityprovider.CognitoIdentityProviderClient;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AuthFactorType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AuthFlowType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.ConfirmSignUpResponse;
import software.amazon.awssdk.services.cognitoidentityprovider.model.ExplicitAuthFlowsType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.InitiateAuthResponse;
import software.amazon.awssdk.services.cognitoidentityprovider.model.PreventUserExistenceErrorTypes;
import software.amazon.awssdk.services.cognitoidentityprovider.model.SignUpResponse;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserPoolTierType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.VerifiedAttributeType;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A passwordless self-service user through the SDK: SignUp without a password, ConfirmSignUp with the
 * SignUp session, USER_AUTH with the ConfirmSignUp session, then GetUserAuthFactors before and after
 * the user sets a password with ChangePassword.
 */
class CognitoPasswordlessSignUpTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final Pattern SIX_DIGITS = Pattern.compile("(?<!\\d)(\\d{6})(?!\\d)");

    @Test
    @DisplayName("SignUp, ConfirmSignUp and USER_AUTH sign a passwordless user in with the confirmation session")
    void passwordlessSignUpSignsInWithTheConfirmationSession() throws Exception {
        try (CognitoIdentityProviderClient cognito = TestFixtures.cognitoClient()) {
            String poolId = cognito.createUserPool(b -> b.poolName("compat-passwordless-" + UUID.randomUUID())
                    .userPoolTier(UserPoolTierType.ESSENTIALS)
                    .autoVerifiedAttributes(VerifiedAttributeType.EMAIL)
                    .policies(p -> p.signInPolicy(s -> s.allowedFirstAuthFactors(
                            AuthFactorType.EMAIL_OTP, AuthFactorType.PASSWORD))))
                    .userPool().id();
            try {
                String clientId = cognito.createUserPoolClient(b -> b.userPoolId(poolId)
                        .clientName("compat-passwordless-app")
                        .preventUserExistenceErrors(PreventUserExistenceErrorTypes.ENABLED)
                        .explicitAuthFlows(ExplicitAuthFlowsType.ALLOW_USER_AUTH,
                                ExplicitAuthFlowsType.ALLOW_REFRESH_TOKEN_AUTH))
                        .userPoolClient().clientId();
                String username = "passwordless-" + UUID.randomUUID();
                String email = username + "@example.com";

                SignUpResponse signUp = cognito.signUp(b -> b.clientId(clientId).username(username)
                        .userAttributes(a -> a.name("email").value(email)));
                assertThat(signUp.userConfirmed()).isFalse();
                assertThat(signUp.session()).hasSizeGreaterThanOrEqualTo(20);

                String code = latestCode(email);
                ConfirmSignUpResponse confirmed = cognito.confirmSignUp(b -> b.clientId(clientId)
                        .username(username).confirmationCode(code).session(signUp.session()));
                assertThat(confirmed.session()).hasSizeGreaterThanOrEqualTo(20);

                InitiateAuthResponse signedIn = cognito.initiateAuth(b -> b.clientId(clientId)
                        .authFlow(AuthFlowType.USER_AUTH)
                        .authParameters(Map.of("USERNAME", username))
                        .session(confirmed.session()));
                assertThat(signedIn.challengeName()).isNull();
                String accessToken = signedIn.authenticationResult().accessToken();
                assertThat(claims(accessToken).path("amr").toString()).isEqualTo("[\"email_otp\"]");
                assertThat(signedIn.authenticationResult().refreshToken()).isNotBlank();

                assertThat(cognito.getUserAuthFactors(b -> b.accessToken(accessToken)).configuredUserAuthFactors())
                        .containsExactly(AuthFactorType.EMAIL_OTP);

                cognito.changePassword(b -> b.accessToken(accessToken).proposedPassword("CompatPassw0rd!"));
                assertThat(cognito.getUserAuthFactors(b -> b.accessToken(accessToken)).configuredUserAuthFactors())
                        .containsExactly(AuthFactorType.PASSWORD, AuthFactorType.EMAIL_OTP);
                InitiateAuthResponse password = cognito.initiateAuth(b -> b.clientId(clientId)
                        .authFlow(AuthFlowType.USER_AUTH)
                        .authParameters(Map.of("USERNAME", username, "PREFERRED_CHALLENGE", "PASSWORD",
                                "PASSWORD", "CompatPassw0rd!")));
                assertThat(claims(password.authenticationResult().accessToken()).path("amr").toString())
                        .isEqualTo("[\"pwd\"]");
            } finally {
                cognito.deleteUserPool(b -> b.userPoolId(poolId));
            }
        }
    }

    private static String latestCode(String recipient) throws Exception {
        URI uri = TestFixtures.endpoint().resolve("/_aws/ses");
        HttpResponse<String> response = HTTP.send(HttpRequest.newBuilder().uri(uri).GET()
                .timeout(Duration.ofSeconds(10)).build(), HttpResponse.BodyHandlers.ofString());
        String body = null;
        for (JsonNode message : JSON.readTree(response.body()).path("messages")) {
            for (JsonNode to : message.path("Destination").path("ToAddresses")) {
                if (recipient.equals(to.asText())) {
                    body = message.path("Body").path("text_part").asText();
                }
            }
        }
        assertThat(body).as("SES should have received the confirmation email for %s", recipient).isNotNull();
        Matcher matcher = SIX_DIGITS.matcher(body);
        assertThat(matcher.find()).as("the confirmation email carries a six-digit code: %s", body).isTrue();
        return matcher.group(1);
    }

    private static JsonNode claims(String jwt) throws Exception {
        return JSON.readTree(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]));
    }
}
