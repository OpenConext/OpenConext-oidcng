package oidc.eduid;

import oidc.model.OpenIDClient;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;
import org.springframework.web.client.RestClient;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

@Service
public class AttributePseudonymisation {

    private static final Log LOG = LogFactory.getLog(AttributePseudonymisation.class);

    private final RestClient restClient;
    private final URI eduIdUri;
    private final boolean enabled;

    public AttributePseudonymisation(@Value("${eduid.uri}") URI eduIdUri,
                                     @Value("${eduid.user}") String user,
                                     @Value("${eduid.password}") String password,
                                     @Value("${eduid.enabled}") boolean enabled) {
        this.eduIdUri = eduIdUri;
        this.enabled = enabled;
        this.restClient = RestClient.builder()
            .defaultHeaders(headers -> {
                headers.setContentType(MediaType.APPLICATION_JSON);
                headers.setAccept(List.of(MediaType.APPLICATION_JSON));
                headers.setBasicAuth(user, password);
            })
            .build();
    }

    /**
     * The Resource Server (RS) needs to be able to identify the user and to make this possible we ask eduID ALA to
     * provide us with the scoped eduID for this RS and the EPPN of the user at his / hers Home Institution. This
     * scenario will only work if the user has linked his / hers eduID account with the RS / Home Institution.
     *
     * @param resourceServer the API owner RS
     * @param openIDClient   the owner of the access token who is calling an API endpoint of the resourceServer
     * @param eduId          the user eduID scoped for openIDClient
     * @return the manipulated attributes
     */
    public Optional<Map<String, String>> pseudonymise(OpenIDClient resourceServer, OpenIDClient openIDClient, String eduId) {
        boolean resourceServerEquals = resourceServer.getClientId().equals(openIDClient.getClientId());
        String resourceServerInstitutionGuid = resourceServer.getInstitutionGuid();
        String clientInstitutionGuid = openIDClient.getInstitutionGuid();

        if (LOG.isDebugEnabled()) {
            LOG.debug(String.format("Starting to pseudonymise for RS %s and openIDclient %s. " +
                    "Enabled is %s, eduId is %s, resourceServerEquals is %s, " +
                    "resourceServerInstitutionGuid is %s, clientInstitutionGuid is %s",
                resourceServer.getClientId(),
                openIDClient.getClientId(),
                enabled,
                eduId,
                resourceServerEquals,
                resourceServerInstitutionGuid,
                clientInstitutionGuid
            ));
        }
        if (enabled && !StringUtils.hasText(resourceServerInstitutionGuid)) {
            LOG.warn("Skipping attribute manipulation and returning empty result for 'pseudonymise' because there is" +
                "no InstitutionGuid for RS: " + resourceServer.getClientId());
            return Optional.empty();
        }
        if (!enabled || !StringUtils.hasText(eduId) || !StringUtils.hasText(resourceServerInstitutionGuid) ||
            resourceServerEquals) {
            LOG.debug("Skipping attribute manipulation and returning empty result for 'pseudonymise'");
            return Optional.empty();
        }
        Map<String, String> result = new HashMap<>();

        URI uri = UriComponentsBuilder.fromUri(eduIdUri)
            .queryParam("eduid", "{eduid}")
            .queryParam("sp_entity_id", "{sp_entity_id}")
            .queryParam("sp_institution_guid", "{sp_institution_guid}")
            .encode()
            .buildAndExpand(eduId, resourceServer.getClientId(), resourceServerInstitutionGuid)
            .toUri();

        ResponseEntity<Map<String, String>> responseEntity =
            restClient.get()
                .uri(uri)
                .retrieve()
                //Do not throw an exception for an error status, this is handled below
                .onStatus(HttpStatusCode::isError, (request, response) -> {
                })
                .toEntity(new ParameterizedTypeReference<>() {
                });
        if (responseEntity.getStatusCode().is2xxSuccessful()) {
            Map<String, String> body = responseEntity.getBody();
            result.putAll(body);
            LOG.debug(String.format("Pseudonymise result %s for RS %s, RP %s", body, resourceServer.getClientId(), openIDClient.getClientId()));
        } else {
            LOG.error(String.format("Error %s occurred in pseudonymise for RS %s, RP %s, response %s",
                responseEntity.getStatusCode(), resourceServer.getClientId(), openIDClient.getClientId(), responseEntity));
            return Optional.empty();
        }
        return Optional.of(result);
    }

}
