package oidc.endpoints;

import com.nimbusds.jwt.PlainJWT;
import io.restassured.response.Response;
import oidc.AbstractIntegrationTest;
import oidc.model.AuthenticationRequest;
import oidc.model.AuthorizationCode;
import oidc.model.OpenIDClient;
import oidc.model.User;
import oidc.secure.SignedJWTTest;
import oidc.user.OidcSamlAuthentication;
import org.junit.Test;
import org.opensaml.saml.saml2.core.Assertion;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.session.Session;
import org.springframework.session.SessionRepository;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.util.MultiValueMap;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.core.StringContains.containsString;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@ActiveProfiles(value = "prod", inheritProfiles = false)
public class AuthorizationEndpointIntegrationTest extends AbstractIntegrationTest implements SignedJWTTest {

    @Autowired
    @SuppressWarnings("rawtypes")
    private SessionRepository sessionRepository;

    @Test
    public void validationScope() {
        Map<String, String> queryParams = new HashMap<>();
        queryParams.put("scope", "openid nope");
        queryParams.put("response_type", "code");
        queryParams.put("client_id", "mock-sp");
        queryParams.put("state", "example");
        queryParams.put("redirect_uri", URLEncoder.encode("http://localhost:3006/redirect", StandardCharsets.UTF_8));

        Response response = doAuthorize(queryParams);
        response
                .then()
                .statusCode(302)
                .body(containsString("not allowed"))
                .header("Location", containsString("example"));
    }

    @Test
    public void unSignedJwtAuthorization() throws Exception {
        OpenIDClient client = openIDClient("mock-sp");
        PlainJWT plainJWT = plainJWT(client.getClientId(), client.getRedirectUrls().get(0));

        Map<String, String> queryParams = new HashMap<>();
        queryParams.put("scope", "openid");
        queryParams.put("response_type", "code");
        queryParams.put("client_id", "mock-sp");
        queryParams.put("state", "openid");
        queryParams.put("redirect_uri", URLEncoder.encode("http://localhost:3006/redirect", StandardCharsets.UTF_8));
        queryParams.put("request", plainJWT.serialize());

        Response response = doAuthorize(queryParams);
        response
                .then()
                .statusCode(302);
        String location = response.getHeader("Location");
        assertEquals(302, response.getStatusCode());
        MultiValueMap<String, String> params = UriComponentsBuilder.fromUriString(location).build().getQueryParams();
        assertEquals("request_not_supported", params.getFirst("error"));
    }

    @Test
    public void noResponseType() {
        Map<String, String> queryParams = new HashMap<>();
        queryParams.put("scope", "openid");
        queryParams.put("client_id", "mock-sp");
        queryParams.put("redirect_uri", URLEncoder.encode("http://localhost:3006/redirect", StandardCharsets.UTF_8));

        Response response = doAuthorize(queryParams);
        String location = response.getHeader("Location");
        assertEquals(302, response.getStatusCode());
        MultiValueMap<String, String> params = UriComponentsBuilder.fromUriString(location).build().getQueryParams();
        assertEquals("invalid_request", params.getFirst("error"));

        //'error_description' field MUST NOT include characters outside the set %09-0A (Tab and LF) / %x0D (CR) / %x20-21 / %x23-5B / %x5D-7E
        assertEquals("Missing+response_type+parameter", params.getFirst("error_description"));
    }

    @Test
    public void publicClientWithPKCE() {
        mongoTemplate.remove(new Query(), AuthenticationRequest.class);
        Response response = given().redirects().follow(false).get(authorizeUrl("challenge-1"));
        assertLoginStarted(response);
        String sessionCookie = response.getCookie("SESSION");
        given().redirects().follow(false).cookie("SESSION", sessionCookie)
                .get("saml2/authenticate?registrationId=oidcng")
                .then().statusCode(302);

        List<AuthenticationRequest> authenticationRequests = mongoTemplate.findAll(AuthenticationRequest.class);
        assertEquals(1, authenticationRequests.size());
        AuthenticationRequest authenticationRequest = authenticationRequests.get(0);
        assertTrue(authenticationRequest.getOriginalRequestUrl().endsWith("&continue"));

        response = given().redirects().follow(false)
                .urlEncodingEnabled(false)
                .cookie("SESSION", authenticatedSession("mock-sp", authenticationRequest))
                .get(authenticationRequest.getOriginalRequestUrl());
        assertEquals(302, response.getStatusCode());
        assertTrue(response.getHeader("Location").contains("code="));
        assertEquals("challenge-1", mongoTemplate.findAll(AuthorizationCode.class).get(0).getCodeChallenge());
    }

    @Test
    public void newAuthorizationRequestInAuthenticatedSessionStartsNewLogin() {
        //E.g. after an approved device code or an abandoned consent. The next request always has another code_challenge
        AuthenticationRequest previous = savedAuthenticationRequest("mock-sp", authorizeUrl("challenge-1") + "&continue");
        Response response = given().redirects().follow(false)
                .urlEncodingEnabled(false)
                .cookie("SESSION", authenticatedSession("mock-sp", previous))
                .get(authorizeUrl("challenge-2"));
        assertLoginStarted(response);
        assertEquals(0, mongoTemplate.findAll(AuthorizationCode.class).size());
    }

    @Test
    public void newAuthorizationRequestForOtherClientStartsNewLogin() {
        AuthenticationRequest previous = savedAuthenticationRequest("mock-rp", "/oidc/authorize?client_id=mock-rp&continue");
        Response response = given().redirects().follow(false)
                .urlEncodingEnabled(false)
                .cookie("SESSION", authenticatedSession("mock-rp", previous))
                .get(authorizeUrl("challenge-1"));
        assertLoginStarted(response);
        assertEquals(0, mongoTemplate.findAll(AuthorizationCode.class).size());
    }

    @Test
    public void replayedRequestWithChangedParametersIsRejected() {
        AuthenticationRequest previous = savedAuthenticationRequest("mock-sp", authorizeUrl("challenge-1") + "&continue");
        given().redirects().follow(false)
                .urlEncodingEnabled(false)
                .cookie("SESSION", authenticatedSession("mock-sp", previous))
                .get(authorizeUrl("challenge-2") + "&continue")
                .then()
                .statusCode(401)
                .body(containsString("code_challenge"));
        assertEquals(0, mongoTemplate.findAll(AuthorizationCode.class).size());
    }

    //State and nonce are optional when PKCE is used
    private String authorizeUrl(String codeChallenge) {
        return "/oidc/authorize?client_id=mock-sp&response_type=code&scope=openid&code_challenge_method=S256&code_challenge=" +
                codeChallenge + "&redirect_uri=" + URLEncoder.encode("http://localhost:3006/redirect", StandardCharsets.UTF_8);
    }

    private void assertLoginStarted(Response response) {
        assertEquals(302, response.getStatusCode());
        String location = response.getHeader("Location");
        assertTrue(location, location.contains("/saml2/authenticate?registrationId=oidcng"));
        assertFalse(location, location.contains("error="));
    }

    private AuthenticationRequest savedAuthenticationRequest(String clientId, String url) {
        Date expiresIn = new Date(System.currentTimeMillis() + 60 * 60 * 1000L);
        return mongoTemplate.insert(new AuthenticationRequest(UUID.randomUUID().toString(), expiresIn, clientId, url));
    }

    //The state of the session after EB has posted the SAML response
    @SuppressWarnings("unchecked")
    private String authenticatedSession(String clientId, AuthenticationRequest authenticationRequest) {
        User user = new User("sub", "urn:collab:person:example.com:admin", "authenticatingAuthority",
                clientId, new HashMap<>(), Collections.emptyList());
        Assertion assertion = mock(Assertion.class, RETURNS_DEEP_STUBS);
        when(assertion.getSubject().getNameID().getValue()).thenReturn("urn:collab:person:example.com:admin");

        Session session = sessionRepository.createSession();
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
                new SecurityContextImpl(new OidcSamlAuthentication(assertion, user, authenticationRequest.getId())));
        sessionRepository.save(session);
        return Base64.getEncoder().encodeToString(session.getId().getBytes(StandardCharsets.UTF_8));
    }

    private Response doAuthorize(Map<String, String> queryParams) {
        Response response = given().redirects().follow(false)
                .when()
                .header("Content-type", "application/json")
                .queryParams(queryParams)
                .get("oidc/authorize");
        Map<String, String> cookies = response.getCookies();

        String location = response.getHeader("Location");
        assertTrue(location.contains("/saml2/authenticate?registrationId=oidcng"));

        //strip the url
        String strippedLocation = location.substring(location.indexOf("saml2/authenticate?registrationId=oidcng"));
        response = given().redirects().follow(false)
                .cookies(cookies)
                .when()
                .get(strippedLocation);
        return response;
    }

}
