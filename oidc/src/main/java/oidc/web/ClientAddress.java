package oidc.web;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.util.StringUtils;

public class ClientAddress {

    private ClientAddress() {
    }

    //X-Forwarded-For is overwritten by the load balancer, so the first hop is the address of the client
    public static String clientAddress(HttpServletRequest request) {
        String xForwardedFor = request.getHeader("X-Forwarded-For");
        return StringUtils.hasText(xForwardedFor) && !xForwardedFor.equalsIgnoreCase("unknown") ?
            xForwardedFor.split(",")[0].trim() : request.getRemoteAddr();
    }
}
