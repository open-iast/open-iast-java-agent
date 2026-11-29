package com.github.java.sec.openiast.idor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Identity resolution: where a request's identity comes from, and that it is fingerprinted. */
class IdentityResolverTest {

  private static Map<String, String> map(String... kv) {
    Map<String, String> m = new HashMap<String, String>();
    for (int i = 0; i + 1 < kv.length; i += 2) {
      m.put(kv[i], kv[i + 1]);
    }
    return m;
  }

  @Test
  void cookieIsCheckedBeforeAuthorization() {
    IdentityResolver.Config config = new IdentityResolver.Config().setCookieName("JSESSIONID");
    String identity =
        IdentityResolver.resolve(
            config,
            map(),
            map("Authorization", "Bearer abcdef"),
            map("JSESSIONID", "sess-123"));
    assertNotNull(identity);
    assertEquals("session:sess-123", identity, "the session cookie wins over the token");
  }

  @Test
  void explicitUserIdHeaderWins() {
    IdentityResolver.Config config = new IdentityResolver.Config().setHeaderName("X-User-Id");
    String identity =
        IdentityResolver.resolve(config, map(), map("X-User-Id", "42"), map("JSESSIONID", "s"));
    assertEquals("header:42", identity);
  }

  @Test
  void authorizationTokenIsFingerprintedNotRaw() {
    IdentityResolver.Config config = new IdentityResolver.Config().useAuthorization(true);
    String identity =
        IdentityResolver.resolve(config, map(), map("Authorization", "Bearer secret-token"), map());
    assertNotNull(identity);
    assertTrue(identity.startsWith("token:"));
    assertTrue(!identity.contains("secret-token"), "the raw token must not leak into an identity");
  }

  @Test
  void noIdentityIsNull() {
    IdentityResolver.Config config = new IdentityResolver.Config();
    assertNull(IdentityResolver.resolve(config, map(), map(), map()));
  }
}
