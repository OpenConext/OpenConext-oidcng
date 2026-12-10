package oidc.model;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.util.Date;

@Document(collection = "authentication_requests")
@Getter
@NoArgsConstructor
@AllArgsConstructor
public class AuthenticationRequest {

    @Id
    private String id;

    private Date expiresIn;

    private String clientId;

    private String originalRequestUrl;

    /*
     * The parameters of the original request as a form-urlencoded string. Needed for POST requests, as the
     * originalRequestUrl then contains no parameters. Null for records saved before this field was introduced.
     */
    private String originalRequestParameters;

    public AuthenticationRequest(String id, Date expiresIn, String clientId, String originalRequestUrl) {
        this(id, expiresIn, clientId, originalRequestUrl, null);
    }
}
