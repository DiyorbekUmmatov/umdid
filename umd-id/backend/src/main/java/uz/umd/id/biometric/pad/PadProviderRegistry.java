package uz.umd.id.biometric.pad;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * PadProviderRegistry
 * Central platform registry for approved Presentation Attack Detection providers.
 * Managed by platform administrators; tenants select only from approved catalog entries.
 */
@Component
public class PadProviderRegistry {

    private static final Logger log = LoggerFactory.getLogger(PadProviderRegistry.class);

    private final Map<String, PadProvider> providers = new ConcurrentHashMap<>();

    public PadProviderRegistry(List<PadProvider> initialProviders) {
        if (initialProviders != null) {
            for (PadProvider provider : initialProviders) {
                registerProvider(provider);
            }
        }
    }

    public synchronized void registerProvider(PadProvider provider) {
        Objects.requireNonNull(provider, "provider must not be null");
        String id = provider.getDescriptor().providerId();
        providers.put(id, provider);
        log.info("Registered PAD provider: {} (version: {})", id, provider.getDescriptor().providerVersion());
    }

    public Optional<PadProvider> getProvider(String providerId) {
        if (providerId == null) return Optional.empty();
        return Optional.ofNullable(providers.get(providerId));
    }

    public List<PadProviderDescriptor> listDescriptors() {
        return providers.values().stream()
                .map(PadProvider::getDescriptor)
                .toList();
    }

    public Optional<PadProvider> getDefaultActiveProvider() {
        return providers.values().stream()
                .filter(p -> p.getDescriptor().supportedCapabilities().contains(PadCapability.ACTIVE_GESTURE_CHALLENGE))
                .findFirst();
    }
}
