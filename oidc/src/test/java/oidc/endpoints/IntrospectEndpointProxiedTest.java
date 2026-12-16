package oidc.endpoints;

import com.github.tomakehurst.wiremock.client.BasicCredentials;
import com.github.tomakehurst.wiremock.client.ResponseDefinitionBuilder;
import com.github.tomakehurst.wiremock.junit.WireMockRule;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.restassured.response.Response;
import oidc.AbstractIntegrationTest;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;
import org.springframework.boot.test.context.SpringBootTest;

import java.io.IOException;
import java.time.Instant;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static io.restassured.RestAssured.given;
import static org.junit.Assert.assertEquals;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = {
        "cron.node-cron-job-responsible=false",
        "features.proxied-token-introspection=true",
        "proxied-token-introspection.trusted-authorization-servers[0].issuer=https://as2.example.org/",
        "proxied-token-introspection.trusted-authorization-servers[0].jwks-uri=http://localhost:8095/jwks",
        "proxied-token-introspection.trusted-authorization-servers[0].introspection-uri=http://localhost:8095/introspect",
        "proxied-token-introspection.trusted-authorization-servers[0].client-id=as1",
        "proxied-token-introspection.trusted-authorization-servers[0].secret=as1-secret",
        "proxied-token-introspection.trusted-authorization-servers[1].issuer=https://no-jwks.example.org",
        "proxied-token-introspection.trusted-authorization-servers[1].jwks-uri=http://localhost:8095/no-jwks",
        "proxied-token-introspection.trusted-authorization-servers[1].introspection-uri=http://localhost:8095/introspect",
        "proxied-token-introspection.trusted-authorization-servers[1].client-id=as1",
        "proxied-token-introspection.trusted-authorization-servers[1].secret=as1-secret"
    })
public class IntrospectEndpointProxiedTest extends AbstractIntegrationTest {

    private static final String ISSUER = "https://as2.example.org/";
    private static final Map<String, Object> INACTIVE = Map.of("active", false);

    private static RSAKey rsaKey;

    @ClassRule
    public static WireMockRule wireMockRule = new WireMockRule(8095);

    @BeforeClass
    public static void beforeClass() throws JOSEException {
        rsaKey = new RSAKeyGenerator(2048).keyID("as2-key").generate();
    }

    @Before
    public void stubAuthorizationServer() {
        //Remove the stubs and the recorded requests of the other tests
        reset();
        stubFor(get(urlPathEqualTo("/jwks")).willReturn(okJson(new JWKSet(rsaKey).toString())));
        stubFor(get(urlPathEqualTo("/no-jwks")).willReturn(aResponse().withStatus(500)));
    }

    @Test
    public void activeTokenAllClaimsUnchanged() throws Exception {
        Map<String, Object> claims = activeClaims();
        stubIntrospection(claims);
        String token = token(rsaKey, JOSEObjectType.JWT, ISSUER, 3600);

        assertEquals(claims, introspect(token));

        verify(1, postRequestedFor(urlPathEqualTo("/introspect"))
            .withBasicAuth(new BasicCredentials("as1", "as1-secret"))
            .withHeader("Content-Type", containing("application/x-www-form-urlencoded"))
            .withRequestBody(containing("token=" + token)));
    }

    @Test
    public void activeTokenWithAccessTokenType() throws Exception {
        Map<String, Object> claims = activeClaims();
        stubIntrospection(claims);

        assertEquals(claims, introspect(token(rsaKey, new JOSEObjectType("at+jwt"), ISSUER, 3600)));
        assertEquals(claims, introspect(token(rsaKey, null, ISSUER, 3600)));
    }

    @Test
    public void missingIssuerInResponseIsAdded() throws Exception {
        stubIntrospection(Map.of("active", true, "sub", "5ba552d67"));

        assertEquals(Map.of("active", true, "sub", "5ba552d67", "iss", ISSUER), introspect(validToken()));
    }

    @Test
    public void inactiveTokenHasNoOtherClaims() throws Exception {
        stubIntrospection(Map.of("active", false, "sub", "5ba552d67", "reason", "revoked"));

        assertEquals(INACTIVE, introspect(validToken()));
        verify(1, postRequestedFor(urlPathEqualTo("/introspect")));
    }

    @Test
    public void invalidSignatures() throws Exception {
        stubIntrospection(activeClaims());

        RSAKey sameKeyId = new RSAKeyGenerator(2048).keyID(rsaKey.getKeyID()).generate();
        assertNotIntrospected(token(sameKeyId, JOSEObjectType.JWT, ISSUER, 3600));

        RSAKey unknownKeyId = new RSAKeyGenerator(2048).keyID("unknown").generate();
        assertNotIntrospected(token(unknownKeyId, JOSEObjectType.JWT, ISSUER, 3600));

        //Symmetric signature, with the public key of the Authorization Server as the secret
        SignedJWT symmetric = new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.HS256).keyID(rsaKey.getKeyID()).build(), claimsSet(ISSUER, 3600));
        symmetric.sign(new MACSigner(rsaKey.toPublicKey().getEncoded()));
        assertNotIntrospected(symmetric.serialize());
    }

    @Test
    public void expiredToken() throws Exception {
        stubIntrospection(activeClaims());

        assertNotIntrospected(token(rsaKey, JOSEObjectType.JWT, ISSUER, -3600));
    }

    @Test
    public void unsupportedType() throws Exception {
        stubIntrospection(activeClaims());

        assertNotIntrospected(token(rsaKey, new JOSEObjectType("logout+jwt"), ISSUER, 3600));
    }

    @Test
    public void untrustedIssuer() throws Exception {
        //The issuer must be an exact match
        for (String issuer : List.of("https://unknown.example.org", "https://as2.example.org")) {
            assertEquals(INACTIVE, introspect(token(rsaKey, JOSEObjectType.JWT, issuer, 3600)));
        }
        verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    public void jwksNotAvailable() throws Exception {
        stubIntrospection(activeClaims());

        assertNotIntrospected(token(rsaKey, JOSEObjectType.JWT, "https://no-jwks.example.org", 3600));
        verify(moreThanOrExactly(1), getRequestedFor(urlPathEqualTo("/no-jwks")));
    }

    @Test
    public void errorResponses() throws Exception {
        stubFor(get(urlPathEqualTo("/other")).willReturn(okJson(objectMapper.writeValueAsString(activeClaims()))));
        stubFor(post(urlPathEqualTo("/other")).willReturn(okJson(objectMapper.writeValueAsString(activeClaims()))));

        for (ResponseDefinitionBuilder response : List.of(
            aResponse().withStatus(401),
            aResponse().withStatus(500),
            aResponse().withStatus(302).withHeader("Location", "http://localhost:8095/other"),
            aResponse().withStatus(307).withHeader("Location", "http://localhost:8095/other"),
            okJson("nope"),
            okJson("{}"))) {
            stubFor(post(urlPathEqualTo("/introspect")).willReturn(response));
            assertEquals(INACTIVE, introspect(validToken()));
        }
        verify(6, postRequestedFor(urlPathEqualTo("/introspect")));
        verify(0, anyRequestedFor(urlPathEqualTo("/other")));
    }

    @Test
    public void timeout() throws Exception {
        stubFor(post(urlPathEqualTo("/introspect"))
            .willReturn(okJson(objectMapper.writeValueAsString(activeClaims())).withFixedDelay(6_000)));

        assertEquals(INACTIVE, introspect(validToken()));
    }

    @Test
    public void differentIssuerInResponse() throws Exception {
        Map<String, Object> claims = activeClaims();
        claims.put("iss", "https://other.example.org");
        stubIntrospection(claims);

        assertEquals(INACTIVE, introspect(validToken()));
    }

    @Test
    public void refreshToken() throws Exception {
        Map<String, Object> claims = activeClaims();
        claims.put("token_type", "Refresh");
        stubIntrospection(claims);

        assertEquals(INACTIVE, introspect(validToken()));
    }

    @Test
    public void notAuthorized() throws Exception {
        assertEquals(401, doIntrospect("mock-sp", "nope", validToken()).statusCode());
        //Not a resource server
        assertEquals(401, doIntrospect("mock-rp", "secret", validToken()).statusCode());
        verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    public void ownToken() throws IOException {
        String accessToken = (String) doToken(doAuthorize()).get("access_token");

        Map<String, Object> result = introspect(accessToken);

        assertEquals(true, result.get("active"));
        assertEquals("https://org.openconext.local.oidc.ng", result.get("iss"));
        assertEquals("mock-sp", result.get("client_id"));
        verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    public void ownIssuerWithForeignSignature() throws Exception {
        //The issuer is not to be trusted without validation
        assertEquals(INACTIVE, introspect(token(rsaKey, JOSEObjectType.JWT, "https://org.openconext.local.oidc.ng", 3600)));
        verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    public void noIssuer() throws Exception {
        assertEquals(INACTIVE, introspect(token(rsaKey, JOSEObjectType.JWT, null, 3600)));
        assertEquals(INACTIVE, introspect("opaque"));
        verify(0, anyRequestedFor(anyUrl()));
    }

    private void assertNotIntrospected(String token) {
        assertEquals(INACTIVE, introspect(token));
        verify(0, postRequestedFor(urlPathEqualTo("/introspect")));
    }

    private void stubIntrospection(Map<String, Object> claims) throws IOException {
        stubFor(post(urlPathEqualTo("/introspect")).willReturn(okJson(objectMapper.writeValueAsString(claims))));
    }

    private Map<String, Object> activeClaims() {
        Map<String, Object> claims = new HashMap<>();
        claims.put("active", true);
        claims.put("iss", ISSUER);
        claims.put("sub", "5ba552d67");
        claims.put("client_id", "s6BhdRkqt3");
        claims.put("scope", "openid profile email entitlements");
        claims.put("token_type", "Bearer");
        claims.put("exp", 1746083166);
        claims.put("iat", 1746079566);
        claims.put("jti", "dbe39bf3a3ba4238a513f51d6e1691c4");
        claims.put("aud", List.of("rs1", "rs2"));
        claims.put("entitlements", List.of("e9e30dba-f08f-4109-8486-d5c6a331660a", "entitlement2"));
        claims.put("address", Map.of("country", "NL"));
        return claims;
    }

    private String validToken() throws JOSEException {
        return token(rsaKey, JOSEObjectType.JWT, ISSUER, 3600);
    }

    private String token(RSAKey key, JOSEObjectType type, String issuer, int validitySeconds) throws JOSEException {
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256).type(type).keyID(key.getKeyID()).build();
        SignedJWT signedJWT = new SignedJWT(header, claimsSet(issuer, validitySeconds));
        signedJWT.sign(new RSASSASigner(key));
        return signedJWT.serialize();
    }

    private JWTClaimsSet claimsSet(String issuer, int validitySeconds) {
        return new JWTClaimsSet.Builder()
            .issuer(issuer)
            .subject("5ba552d67")
            .jwtID(UUID.randomUUID().toString())
            .expirationTime(Date.from(Instant.now().plusSeconds(validitySeconds)))
            .build();
    }

    private Map<String, Object> introspect(String token) {
        Response response = doIntrospect("resource-server-playground-client", "secret", token);
        assertEquals(200, response.statusCode());
        return response.as(mapTypeRef);
    }

    private Response doIntrospect(String clientId, String secret, String token) {
        return given()
            .when()
            .header("Content-type", "application/x-www-form-urlencoded")
            .auth()
            .preemptive()
            .basic(clientId, secret)
            .formParam("token", token)
            .post("oidc/introspect");
    }

}
