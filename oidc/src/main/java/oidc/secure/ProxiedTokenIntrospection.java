package oidc.secure;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.TokenIntrospectionRequest;
import com.nimbusds.oauth2.sdk.TokenIntrospectionSuccessResponse;
import com.nimbusds.oauth2.sdk.auth.ClientAuthentication;
import com.nimbusds.oauth2.sdk.auth.ClientSecretBasic;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.token.BearerAccessToken;
import lombok.SneakyThrows;
import oidc.config.TrustedAuthorizationServers;
import oidc.config.TrustedAuthorizationServers.TrustedAuthorizationServer;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.Assert;

import java.io.IOException;
import java.net.URI;
import java.net.URL;
import java.util.HashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;

/**
 * Introspection of access tokens that are not issued by us, but by another - trusted - Authorization Server.
 * See AARC-G052 - OAuth 2.0 Proxied Token Introspection, https://doi.org/10.5281/zenodo.10205863
 */
@Service
public class ProxiedTokenIntrospection {

    private static final Log LOG = LogFactory.getLog(ProxiedTokenIntrospection.class);

    private static final int TIMEOUT_MILLIS = 5_000;

    private static final Set<JWSAlgorithm> ASYMMETRIC_ALGORITHMS = asymmetricAlgorithms();

    private final boolean enabled;
    private final String ownIssuer;
    private final Map<String, AuthorizationServer> authorizationServers;

    public ProxiedTokenIntrospection(TrustedAuthorizationServers trustedAuthorizationServers,
                                     @Value("${features.proxied-token-introspection:false}") boolean enabled,
                                     @Value("${sp.entity_id}") String ownIssuer) {
        this.enabled = enabled;
        this.ownIssuer = ownIssuer;
        if (enabled) {
            trustedAuthorizationServers.validate();
            this.authorizationServers = trustedAuthorizationServers.getTrustedAuthorizationServers().stream()
                .collect(Collectors.toMap(TrustedAuthorizationServer::getIssuer, this::authorizationServer));
            LOG.info("Proxied token introspection is enabled for issuers " + this.authorizationServers.keySet());
        } else {
            this.authorizationServers = Map.of();
        }
    }

    /**
     * @return true if the feature is enabled and the token states that it is issued by another Authorization Server
     */
    public boolean isApplicable(String token) {
        return enabled && parse(token)
            .map(foreignToken -> !ownIssuer.equals(foreignToken.issuer()))
            .orElse(false);
    }

    /**
     * Introspect the token at the Authorization Server that issued the token.
     *
     * @param logContext identifies the calling Resource Server and its IP address in log statements
     * @return the unchanged claims of the issuing Authorization Server, or only active=false if there is any doubt
     */
    public Map<String, Object> introspect(String token, String logContext) {
        return parse(token)
            .flatMap(foreignToken -> doIntrospect(foreignToken, logContext))
            .orElseGet(() -> Map.of("active", false));
    }

    private Optional<Map<String, Object>> doIntrospect(ForeignToken token, String logContext) {
        AuthorizationServer authorizationServer = authorizationServers.get(token.issuer());
        if (authorizationServer == null) {
            LOG.warn(String.format("Issuer of %s is not a trusted Authorization Server, %s", token, logContext));
            return Optional.empty();
        }
        try {
            //Verifies the signature, the issuer and the expiration
            authorizationServer.jwtProcessor().process(token.signedJWT(), null);
        } catch (BadJOSEException | JOSEException e) {
            LOG.warn(String.format("Validation failed of %s: %s, %s", token, e.getMessage(), logContext));
            return Optional.empty();
        }
        TokenIntrospectionSuccessResponse response;
        try {
            response = callIntrospectionEndpoint(authorizationServer, token);
        } catch (IOException | ParseException e) {
            LOG.warn(String.format("Introspection failed for %s: %s, %s", token, e.getMessage(), logContext));
            return Optional.empty();
        }
        return claims(token, response, logContext);
    }

    private TokenIntrospectionSuccessResponse callIntrospectionEndpoint(AuthorizationServer authorizationServer,
                                                                        ForeignToken token) throws IOException, ParseException {
        HTTPRequest httpRequest = new TokenIntrospectionRequest(
            authorizationServer.introspectionUri(),
            authorizationServer.clientAuthentication(),
            new BearerAccessToken(token.signedJWT().serialize())).toHTTPRequest();
        httpRequest.setAccept("application/json");
        httpRequest.setConnectTimeout(TIMEOUT_MILLIS);
        httpRequest.setReadTimeout(TIMEOUT_MILLIS);
        //Never send the token and our credentials to another location
        httpRequest.setFollowRedirects(false);
        //Throws a ParseException for every status other than 200
        return TokenIntrospectionSuccessResponse.parse(httpRequest.send());
    }

    private Optional<Map<String, Object>> claims(ForeignToken token, TokenIntrospectionSuccessResponse response, String logContext) {
        if (!response.isActive()) {
            LOG.info(String.format("Not active: %s, %s", token, logContext));
            return Optional.empty();
        }
        Map<String, Object> claims = new TreeMap<>(response.toJSONObject());
        Object issuer = claims.putIfAbsent("iss", token.issuer());
        if (issuer != null && !token.issuer().equals(issuer)) {
            LOG.warn(String.format("Introspection response has a different issuer %s for %s, %s", issuer, token, logContext));
            return Optional.empty();
        }
        //For example refresh tokens can not be used by a RS
        Object tokenType = claims.get("token_type");
        if (tokenType != null && !"Bearer".equalsIgnoreCase(tokenType.toString())) {
            LOG.warn(String.format("Introspection response has unsupported token_type %s for %s, %s", tokenType, token, logContext));
            return Optional.empty();
        }
        LOG.info(String.format("Returning proxied introspect active true for %s, %s", token, logContext));
        return Optional.of(claims);
    }

    private Optional<ForeignToken> parse(String token) {
        try {
            SignedJWT signedJWT = SignedJWT.parse(token);
            JWTClaimsSet claimsSet = signedJWT.getJWTClaimsSet();
            return Optional.ofNullable(claimsSet.getIssuer())
                .map(issuer -> new ForeignToken(signedJWT, issuer, claimsSet.getJWTID()));
        } catch (java.text.ParseException e) {
            return Optional.empty();
        }
    }

    @SneakyThrows
    private AuthorizationServer authorizationServer(TrustedAuthorizationServer server) {
        String issuer = server.getIssuer();
        Assert.isTrue(!ownIssuer.equals(issuer), "Our own issuer can not be a trusted Authorization Server: " + issuer);

        URL jwksUrl = JWTRequest.validateUrl(server.getJwksUri());
        URI introspectionUri = URI.create(JWTRequest.validateUrl(server.getIntrospectionUri()).toString());
        ClientAuthentication clientAuthentication =
            new ClientSecretBasic(new ClientID(server.getClientId()), new Secret(server.getSecret()));
        return new AuthorizationServer(introspectionUri, clientAuthentication, jwtProcessor(issuer, jwksUrl));
    }

    private DefaultJWTProcessor<SecurityContext> jwtProcessor(String issuer, URL jwksUrl) {
        //The keys are cached, and (rate limited) refreshed when a token is signed with an unknown key
        JWKSource<SecurityContext> jwkSource = JWKSourceBuilder
            .create(jwksUrl, new DefaultResourceRetriever(TIMEOUT_MILLIS, TIMEOUT_MILLIS, JWKSourceBuilder.DEFAULT_HTTP_SIZE_LIMIT))
            .retrying(true)
            .build();
        DefaultJWTProcessor<SecurityContext> jwtProcessor = new DefaultJWTProcessor<>();
        jwtProcessor.setJWSKeySelector(new JWSVerificationKeySelector<>(ASYMMETRIC_ALGORITHMS, jwkSource));
        //The type at+jwt is defined in https://www.rfc-editor.org/rfc/rfc9068, but the use of typ is not mandatory
        jwtProcessor.setJWSTypeVerifier(new DefaultJOSEObjectTypeVerifier<>(
            JOSEObjectType.JWT, new JOSEObjectType("at+jwt"), new JOSEObjectType("application/at+jwt"), null));
        jwtProcessor.setJWTClaimsSetVerifier(new DefaultJWTClaimsVerifier<>(
            new JWTClaimsSet.Builder().issuer(issuer).build(), Set.of("exp")));
        return jwtProcessor;
    }

    private static Set<JWSAlgorithm> asymmetricAlgorithms() {
        Set<JWSAlgorithm> algorithms = new HashSet<>(JWSAlgorithm.Family.RSA);
        algorithms.addAll(JWSAlgorithm.Family.EC);
        return algorithms;
    }

    private record AuthorizationServer(URI introspectionUri,
                                       ClientAuthentication clientAuthentication,
                                       DefaultJWTProcessor<SecurityContext> jwtProcessor) {
    }

    private record ForeignToken(SignedJWT signedJWT, String issuer, String jwtId) {

        //Used for logging, the token itself must not be logged because it can be used at other resource servers
        @Override
        public String toString() {
            //The claims are not verified yet, prevent the forging of log entries
            return String.format("access_token with issuer %s and jti %s", issuer, jwtId).replaceAll("\\p{Cntrl}", "");
        }
    }

}
