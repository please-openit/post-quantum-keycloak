package it.pleaseopen.keycloak.pqc.keys;

import java.util.stream.Stream;

import org.jboss.logging.Logger;
import org.keycloak.component.ComponentModel;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.keys.KeyProvider;

/**
 * Loads its key once per component instance (cached in a component note, like the built-in providers); a key that
 * cannot be loaded is logged and not published rather than failing the whole realm key manager.
 */
abstract class AbstractPqKeyProvider implements KeyProvider {

    private static final Logger LOG = Logger.getLogger(AbstractPqKeyProvider.class);
    private static final String NOTE = KeyWrapper.class.getName();

    private final KeyWrapper key;

    AbstractPqKeyProvider(ComponentModel model) {
        KeyWrapper cached = model.getNote(NOTE);
        if (cached == null) {
            try {
                cached = loadKey(model);
                model.setNote(NOTE, cached);
            } catch (Exception e) {
                LOG.warnf("Key provider %s (%s) could not load its key: %s", model.getName(), model.getProviderId(), e.toString());
            }
        }
        this.key = cached;
    }

    protected abstract KeyWrapper loadKey(ComponentModel model) throws Exception;

    @Override
    public Stream<KeyWrapper> getKeysStream() {
        return key == null ? Stream.empty() : Stream.of(key);
    }
}
