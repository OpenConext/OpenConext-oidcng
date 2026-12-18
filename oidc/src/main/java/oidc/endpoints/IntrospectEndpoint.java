package oidc.endpoints;

import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.TokenIntrospectionRequest;
import com.nimbusds.oauth2.sdk.auth.ClientAuthentication;
import com.nimbusds.oauth2.sdk.auth.PlainClientSecret;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.http.JakartaServletUtils;
import jakarta.servlet.http.HttpServletRequest;
import oidc.eduid.AttributePseudonymisation;
import oidc.exceptions.UnauthorizedException;
import oidc.exceptions.UnknownClientException;
import oidc.log.MDCContext;
import oidc.model.AccessToken;
import oidc.model.OpenIDClient;
import oidc.model.User;
import oidc.repository.AccessTokenRepository;
import oidc.repository.OpenIDClientRepository;
import oidc.secure.ProxiedTokenIntrospection;
import oidc.secure.TokenGenerator;
import oidc.web.ClientAddress;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.CollectionUtils;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.time.Clock;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

@RestController
public class IntrospectEndpoint extends SecureEndpoint {

    private static final Log LOG = LogFactory.getLog(IntrospectEndpoint.class);

    private final AccessTokenRepository accessTokenRepository;
    private final OpenIDClientRepository openIDClientRepository;
    private final String issuer;
    private final TokenGenerator tokenGenerator;
    private final AttributePseudonymisation attributePseudonymisation;
    private final ProxiedTokenIntrospection proxiedTokenIntrospection;
    private final boolean enforceEduidResourceServerLinkedAccount;


    public IntrospectEndpoint(AccessTokenRepository accessTokenRepository,
                              OpenIDClientRepository openIDClientRepository,
                              TokenGenerator tokenGenerator,
                              AttributePseudonymisation attributePseudonymisation,
                              ProxiedTokenIntrospection proxiedTokenIntrospection,
                              @Value("${sp.entity_id}") String issuer,
                              @Value("${features.enforce-eduid-resource-server-linked-account}") boolean enforceEduidResourceServerLinkedAccount) {
        this.accessTokenRepository = accessTokenRepository;
        this.openIDClientRepository = openIDClientRepository;
        this.tokenGenerator = tokenGenerator;
        this.attributePseudonymisation = attributePseudonymisation;
        this.proxiedTokenIntrospection = proxiedTokenIntrospection;
        this.issuer = issuer;
        this.enforceEduidResourceServerLinkedAccount = enforceEduidResourceServerLinkedAccount;

    }

    @PostMapping(value = {"oidc/introspect"}, consumes = {MediaType.APPLICATION_FORM_URLENCODED_VALUE})
    public ResponseEntity<Map<String, Object>> introspect(HttpServletRequest request) throws ParseException, IOException, java.text.ParseException {
        HTTPRequest httpRequest = JakartaServletUtils.createHTTPRequest(request);
        TokenIntrospectionRequest tokenIntrospectionRequest = TokenIntrospectionRequest.parse(httpRequest);
        ClientAuthentication clientAuthentication = tokenIntrospectionRequest.getClientAuthentication();
        String accessTokenValue = tokenIntrospectionRequest.getToken().getValue();
        String ipAddress = ClientAddress.clientAddress(request);

        //https://tools.ietf.org/html/rfc7662 is vague about the authorization requirements, but we enforce basic auth
        if (!(clientAuthentication instanceof PlainClientSecret)) {
            LOG.warn(String.format("No authentication present, IP: %s", ipAddress));
            throw new UnauthorizedException("Invalid user / secret");
        }
        String clientId = clientAuthentication.getClientID().getValue();
        OpenIDClient resourceServer = openIDClientRepository.findOptionalByClientId(clientId)
            .orElseThrow(() -> {
                LOG.warn(String.format("Unknown RS %s, IP: %s", clientId, ipAddress));
                return new UnknownClientException(clientId);
            });
        String logContext = String.format("RS: %s, IP: %s", clientId, ipAddress);
        MDCContext.mdcContext("action", "Introspect", "rp", resourceServer.getClientId());
        boolean proxiedIntrospection = proxiedTokenIntrospection.isApplicable(accessTokenValue);
        if (!proxiedIntrospection) {
            //We don't log tokens of other Authorization Servers
            MDCContext.mdcContext("accessTokenValue", accessTokenValue);
        }

        if (!secretsMatch((PlainClientSecret) clientAuthentication, resourceServer)) {
            LOG.warn("Secret does not match, " + logContext);
            throw new UnauthorizedException("Invalid user / secret");
        }
        if (!resourceServer.isResourceServer()) {
            LOG.warn("Client is not configured as resource server, " + logContext);
            throw new UnauthorizedException("Requires ResourceServer");
        }

        if (proxiedIntrospection) {
            return ResponseEntity.ok(proxiedTokenIntrospection.introspect(accessTokenValue, logContext));
        }

        Optional<SignedJWT> optionalSignedJWT;
        try {
            optionalSignedJWT = tokenGenerator.parseAndValidateSignedJWT(accessTokenValue);
        } catch (IllegalArgumentException e) {
            //Thrown when the signing key is unknown, either because it is deleted or because the token is not issued by us
            LOG.warn("Unknown signing key for access_token, " + logContext);
            return ResponseEntity.ok(Collections.singletonMap("active", false));
        }
        if (!optionalSignedJWT.isPresent()) {
            LOG.warn(String.format("Invalid access_token %s, %s", accessTokenValue, logContext));
            return ResponseEntity.ok(Collections.singletonMap("active", false));
        }
        SignedJWT signedJWT = optionalSignedJWT.get();
        String jwtId = signedJWT.getJWTClaimsSet().getJWTID();
        Optional<AccessToken> optionalAccessToken = accessTokenRepository.findByJwtId(jwtId);
        if (!optionalAccessToken.isPresent()) {
            LOG.warn(String.format("No access_token found %s, %s", accessTokenValue, logContext));
            return ResponseEntity.ok(Collections.singletonMap("active", false));
        }
        AccessToken accessToken = optionalAccessToken.get();
        if (accessToken.isExpired(Clock.systemDefaultZone())) {
            LOG.warn(String.format("Access token is expired %s, %s", accessTokenValue, logContext));
            return ResponseEntity.ok(Collections.singletonMap("active", false));
        }

        List<String> scopes = accessToken.getScopes();
        Map<String, Object> result = new TreeMap<>();
        boolean isUserAccessToken = !accessToken.isClientCredentials();

        //Applies to user access tokens and to client_credentials tokens
        OpenIDClient openIDClient = openIDClientRepository.findOptionalByClientId(accessToken.getClientId())
            .orElseThrow(() -> new UnknownClientException(accessToken.getClientId()));
        if (!openIDClient.getClientId().equals(resourceServer.getClientId()) &&
            !openIDClient.getAllowedResourceServers().contains(resourceServer.getClientId())) {
            String message = String.format("RP %s is not allowed to use the API of resource server %s. Allowed resource servers are %s",
                accessToken.getClientId(), resourceServer.getClientId(), openIDClient.getAllowedResourceServers());
            LOG.warn(String.format("%s, IP: %s", message, ipAddress));
            throw new UnauthorizedException(message);
        }

        if (isUserAccessToken) {
            User user = tokenGenerator.decryptAccessTokenWithEmbeddedUserInfo(signedJWT);
            result.put("updated_at", user.getUpdatedAt());
            if (resourceServer.isIncludeUnspecifiedNameID()) {
                result.put("unspecified_id", user.getUnspecifiedNameId());
            }
            result.put("authenticating_authority", user.getAuthenticatingAuthority());
            result.put("sub", user.getSub());
            result.putAll(user.getAttributes());
            List<String> acrClaims = user.getAcrClaims();
            if (!CollectionUtils.isEmpty(acrClaims)) {
                result.put("acr", String.join(" ", acrClaims));
            }

            boolean validPseudonymisation = validPseudonymisation(result, resourceServer, openIDClient);
            if (!validPseudonymisation && enforceEduidResourceServerLinkedAccount) {
                LOG.warn("Pseudonymisation failed. No eduperson_principal_name, " + logContext);
                return ResponseEntity.ok(Collections.singletonMap("active", false));
            }
        }
        //The following claims can not be overridden by the
        result.put("active", true);
        result.put("scope", String.join(" ", scopes));
        result.put("client_id", accessToken.getClientId());
        result.put("exp", accessToken.getExpiresIn().getTime() / 1000L);
        result.put("sub", accessToken.getSub());
        result.put("iss", issuer);
        result.put("token_type", "Bearer");

        LOG.debug(String.format("Returning introspect active %s for RS %s", true, resourceServer.getClientId()));

        return ResponseEntity.ok(result);
    }

    @SuppressWarnings("unchecked")
    private boolean validPseudonymisation(Map<String, Object> userAttributes, OpenIDClient resourceServer, OpenIDClient openIDClient) {
        String eduId = (String) userAttributes.get("eduid");
        Map<String, String> pseudonymiseResult = attributePseudonymisation.pseudonymise(resourceServer, openIDClient, eduId)
            .orElseGet(Collections::emptyMap);
        boolean hasEdupersonPrincipalName = pseudonymiseResult.containsKey("eduperson_principal_name");
        if (hasEdupersonPrincipalName) {
            userAttributes.putAll(pseudonymiseResult);
            return true;
        } else {
            //The user is not linked to an IdP belonging to this RS - only replace the pseudo eduid and not other attributes
            userAttributes.put("eduid", pseudonymiseResult.getOrDefault("eduid", eduId));
            return false;
        }
    }

}
