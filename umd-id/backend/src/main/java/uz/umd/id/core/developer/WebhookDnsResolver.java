package uz.umd.id.core.developer;

import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * Pluggable DNS resolution boundary allowing strict SSRF validation prior to socket connection
 * and deterministic multi-record / DNS-rebinding testing.
 */
@FunctionalInterface
public interface WebhookDnsResolver {
    InetAddress[] resolveAll(String host) throws UnknownHostException;
}
